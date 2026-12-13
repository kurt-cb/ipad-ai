"""A scripted app: what the app does against a server, in Python, so the example can be tested
with no device.

It reads the server's key with a handshake alone, pairs with the code, and from then on sends
nothing to a server that doesn't present that key. It shows pages by fetching them, polls the
agent channel and does what it's told, presses buttons, and sends a talk turn.

References: docs/DESIGN.md
"""
from __future__ import annotations

import http.client
import json
import socket
import ssl
import urllib.parse
import uuid

import selfsigned

WELL_KNOWN = "/.well-known/viewer"
APP = {"id": "com.example.viewer.app", "version": "0.1.0", "platform": "ipados",
       "contract": {"profile": 1, "channel": 1, "bridge": 1}}
TIMEOUT_S = 40


class PinMismatch(Exception):
    """The server presented another key than the one pinned, so nothing was sent."""


def _context() -> ssl.SSLContext:
    """No certificate authority is trusted: the key is checked against the pin instead."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def read_key(host: str, port: int) -> str:
    """The server's key, from a TLS handshake alone: nothing is sent."""
    with socket.create_connection((host, port), timeout=TIMEOUT_S) as raw:
        with _context().wrap_socket(raw, server_hostname=host) as tls:
            return selfsigned.spki_sha256(tls.getpeercert(binary_form=True))


class Answer:
    def __init__(self, status: int, headers: http.client.HTTPMessage, body: bytes):
        self.status, self.headers, self.body = status, headers, body

    def json(self) -> dict:
        return json.loads(self.body)


def request(host: str, port: int, pin: str, method: str, path: str, body: bytes | None = None,
            headers: dict | None = None) -> Answer:
    """One request, sent only once the server has presented the pinned key."""
    conn = http.client.HTTPSConnection(host, port, timeout=TIMEOUT_S, context=_context())
    try:
        conn.connect()
        presented = selfsigned.spki_sha256(conn.sock.getpeercert(binary_form=True))
        if presented != pin:
            raise PinMismatch(f"The server at {host}:{port} presented another key; nothing was sent.")
        conn.request(method, path, body=body, headers=headers or {})
        answer = conn.getresponse()
        return Answer(answer.status, answer.headers, answer.read())
    finally:
        conn.close()


class App:
    """One pairing of the scripted app, and what it shows."""

    DOES = ["show", "note", "play", "stop_audio", "reload", "profile"]

    def __init__(self, host: str, port: int):
        self.host, self.port = host, port
        self.pin = ""
        self.token = ""
        self.device: dict = {}
        self.profile: dict = {}
        self.epoch: str | None = None
        self.seq: int | None = None
        self.shown = ""
        self.url = ""
        self.note = ""
        self.played: list[tuple[str, bytes]] = []
        self.speaker_on = True

    # -- pairing -------------------------------------------------------------------------------------

    def pair(self, code: str, name: str = "Example iPad", kind: str = "ipad") -> Answer:
        """Pair with the code the server shows. The key, token and profile are kept only on a 201."""
        pin = read_key(self.host, self.port)
        body = json.dumps({"code": code, "name": name, "kind": kind, "app": APP}).encode()
        answer = request(self.host, self.port, pin, "POST", f"{WELL_KNOWN}/pair", body,
                         {"Content-Type": "application/json"})
        if answer.status == 201:
            doc = answer.json()
            self.pin, self.token, self.device, self.profile = pin, doc["token"], doc["device"], doc["profile"]
            start = next((b for b in self.profile["buttons"] if b.get("start")), None) or \
                next(b for b in self.profile["buttons"] if b["kind"] == "page")
            self.shown, self.url = start["id"], start["path"]
        return answer

    def get(self, path: str) -> Answer:
        return request(self.host, self.port, self.pin, "GET", path, headers=self._auth())

    def post_json(self, path: str, doc: dict) -> Answer:
        headers = {**self._auth(), "Content-Type": "application/json"}
        return request(self.host, self.port, self.pin, "POST", path, json.dumps(doc).encode(), headers)

    def _auth(self) -> dict:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def button(self, button_id: str) -> dict:
        return next(b for b in self.profile["buttons"] if b["id"] == button_id)

    # -- what the person sees and does -------------------------------------------------------------------

    def state(self) -> dict:
        return {"event": "state", "button": self.shown, "url": self.url, "overlay": None, "view": None,
                "foreground": True, "mic": None, "speaker": "on" if self.speaker_on else "off"}

    def hello(self) -> Answer:
        hello = {"event": "hello", "app": APP, "model": "Example tablet", "does": self.DOES,
                 "screen": {"width": 1180, "height": 820, "scale": 2}, "foreground": True}
        return self.post_events([hello, self.state()])

    def post_events(self, events: list[dict]) -> Answer:
        return self.post_json(self.profile["features"]["channel"]["path"], {"events": events})

    def show(self, button_id: str, path: str | None = None) -> Answer:
        """Show a page button's page, by fetching it through the pinned key."""
        button = self.button(button_id)
        url = path or button["path"]
        page = self.get(url)
        if page.status == 200:
            self.shown, self.url = button_id, url
        return page

    def press(self, button_id: str, pcm: bytes = b"") -> Answer:
        """The person presses a button: a page is shown, a talk turn sent, or an action told."""
        button = self.button(button_id)
        if button["kind"] == "page":
            page = self.show(button_id)
            self.post_events([self.state()])
            return page
        if button["kind"] == "talk":
            return self.talk(button["target"], pcm)
        return self.post_events([{"event": "pressed", "button": button_id}])

    def talk(self, target: str, pcm: bytes, part_bytes: int = 32000) -> Answer:
        """One talk turn, in parts; the last answer says what was heard."""
        turn = str(uuid.uuid4())
        talk = self.profile["features"]["talk"]["path"]
        parts = [pcm[i:i + part_bytes] for i in range(0, len(pcm), part_bytes)] or [b""]
        answer = None
        for n, part in enumerate(parts):
            query = {"turn": turn, "target": target, "part": n}
            if n == len(parts) - 1:
                query["end"] = 1
            headers = {**self._auth(), "Content-Type": "application/octet-stream"}
            answer = request(self.host, self.port, self.pin, "POST",
                             f"{talk}?{urllib.parse.urlencode(query)}", part, headers)
            if answer.status != 200:
                break
        return answer

    # -- the agent channel -----------------------------------------------------------------------------------

    def poll(self) -> list[dict]:
        """One poll: the commands the server gives, in order."""
        query = {} if self.seq is None else {"after": self.seq, "epoch": self.epoch}
        path = self.profile["features"]["channel"]["path"]
        answer = self.get(f"{path}?{urllib.parse.urlencode(query)}" if query else path)
        if answer.status != 200:
            raise RuntimeError(f"The channel answered {answer.status}: {answer.body[:200]!r}")
        doc = answer.json()
        self.epoch, self.seq = doc["epoch"], doc["seq"]
        return doc["commands"]

    def obey(self, commands: list[dict]) -> list[dict]:
        """Do each command, and post a result for each, with the state after them."""
        results = [self._do(c) for c in commands]
        if results:
            self.post_events(results + [self.state()])
        return results

    def _do(self, command: dict) -> dict:
        cmd, args, cid = command["cmd"], command["args"], command["id"]
        if cmd not in self.DOES:
            return {"event": "result", "id": cid, "ok": False, "error": f"This app doesn't do {cmd}."}
        if cmd == "show":
            if args["button"] not in {b["id"] for b in self.profile["buttons"] if b["kind"] == "page"}:
                return {"event": "result", "id": cid, "ok": False,
                        "error": f"There's no page button {args['button']} in this server's profile."}
            page = self.show(args["button"], args.get("path"))
            if page.status != 200:
                return {"event": "result", "id": cid, "ok": False, "error": f"The page answered {page.status}."}
            return {"event": "result", "id": cid, "ok": True, "data": {"button": self.shown, "url": self.url}}
        if cmd == "note":
            self.note = args["text"]
            return {"event": "result", "id": cid, "ok": True}
        if cmd == "play":
            return {"event": "result", "id": cid, "ok": True, "data": self._play(args)}
        if cmd == "profile":
            self.profile = self.get(f"{WELL_KNOWN}/profile").json()["profile"]
        return {"event": "result", "id": cid, "ok": True}

    def _play(self, args: dict) -> dict:
        if not self.speaker_on and args["silenceable"]:
            return {"result": "muted", "why": "The speaker switch is off."}
        sound = self.get(args["audio"])
        kind = sound.headers.get("Content-Type", "")
        if sound.status != 200 or kind not in ("audio/wav", "audio/mpeg") or not sound.body:
            return {"result": "failed", "why": f"The server's sound answered {sound.status}, {kind or 'no type'}."}
        self.played.append((args.get("text", ""), sound.body))
        return {"result": "played"}
