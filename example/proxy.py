"""Passing a paired app's requests on to another server, for an example that fronts it.

The example checks the device's credential before anything is passed on, and passes on neither
the credential nor the device's cookie. The other server's answer comes back as it's read, so a
stream of events keeps flowing.

References: example/README.md
"""
from __future__ import annotations

import http.client
import http.cookies
import ssl
import urllib.parse

# Headers that belong to one connection, never passed on (RFC 9110, section 7.6.1).
HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection",
              "te", "trailer", "trailers", "transfer-encoding", "upgrade"}
CHUNK = 64 * 1024


class Unreachable(Exception):
    """The other server couldn't be reached, in words."""


class Upstream:
    """The server an example fronts, by its address: http or https, a host and a port. Its paths are
    passed on as they are, so the address has no path of its own."""

    def __init__(self, url: str, timeout_s: float = 300):
        parts = urllib.parse.urlsplit(url)
        if (parts.scheme not in ("http", "https") or not parts.hostname or parts.path not in ("", "/")
                or parts.query or parts.fragment):
            raise ValueError(f"The server to front is an http or https address with no path, such as "
                             f"http://host:8000: not {url[:80]!r}.")
        self.url = url
        self.scheme = parts.scheme
        self.host = parts.hostname
        self.port = parts.port or (443 if parts.scheme == "https" else 80)
        self.netloc = parts.netloc
        self.timeout_s = timeout_s

    def _connection(self) -> http.client.HTTPConnection:
        if self.scheme == "https":
            return http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout_s,
                                               context=ssl.create_default_context())
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout_s)

    def forward(self, handler, method: str, target: str, body: bytes | None, cookie_name: str) -> None:
        """Pass one request on, and send its answer back through `handler`, as it's read."""
        headers = passed_headers(handler.headers, cookie_name)
        headers["Host"] = self.netloc
        conn = self._connection()
        try:
            try:
                conn.request(method, target, body=body, headers=headers)
                answer = conn.getresponse()
            except (OSError, http.client.HTTPException) as e:
                raise Unreachable(f"The server this one fronts, at {self.url}, didn't answer: "
                                  f"{e.__class__.__name__}.") from None
            handler.send_response(answer.status)
            length = None
            for name, value in answer.getheaders():
                low = name.lower()
                if low in HOP_BY_HOP:
                    continue
                if low == "content-length":
                    length = value
                elif low == "location":
                    value = self.own_location(value)
                elif low == "set-cookie":
                    if cookie_named(value) == cookie_name:
                        continue
                    value = without_domain(value)
                handler.send_header(name, value)
            if length is not None:
                handler.send_header("Content-Length", length)
            else:
                handler.close_connection = True
                handler.send_header("Connection", "close")
            handler.end_headers()
            if method == "HEAD":
                return
            while True:
                chunk = answer.read1(CHUNK)
                if not chunk:
                    break
                handler.wfile.write(chunk)
                handler.wfile.flush()
        finally:
            conn.close()

    def own_location(self, location: str) -> str:
        """A redirect to the other server's own address, written as a path on this one."""
        parts = urllib.parse.urlsplit(location)
        if parts.scheme in ("http", "https") and parts.netloc == self.netloc:
            return urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, parts.fragment))
        return location


def passed_headers(headers, cookie_name: str) -> dict[str, str]:
    """The request's headers as they're passed on: without the connection's own, the host, the
    length (set again from the body), the credential, and the device's cookie."""
    dropped = HOP_BY_HOP | {"host", "content-length", "authorization", "cookie"}
    out = {name: value for name, value in headers.items() if name.lower() not in dropped}
    kept = without_cookie(headers.get("Cookie", ""), cookie_name)
    if kept:
        out["Cookie"] = kept
    return out


def without_cookie(header: str, name: str) -> str:
    """A Cookie header without one cookie, the rest as they were."""
    jar = http.cookies.SimpleCookie()
    try:
        jar.load(header)
    except http.cookies.CookieError:
        return ""
    return "; ".join(f"{k}={m.coded_value}" for k, m in jar.items() if k != name)


def cookie_named(set_cookie: str) -> str:
    """The name of the cookie a Set-Cookie sets."""
    return set_cookie.split(";", 1)[0].split("=", 1)[0].strip()


def without_domain(set_cookie: str) -> str:
    """A Set-Cookie from the other server, kept to this one: its Domain attribute is taken out."""
    return "; ".join(part.strip() for part in set_cookie.split(";") if not part.strip().lower().startswith("domain="))
