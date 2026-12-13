"""The example server's voice (text to sound) and ears (speech to text).

Each is chosen when the server starts:

- the stand-ins, which need nothing: a chime as the voice, and ears that hear nothing;
- Piper as the voice, run as its own program when it's installed and a voice model is given. It
  needs no account and no network;
- Vosk as the ears, when its Python package is installed and a model is downloaded. It needs no
  account and no network;
- Google Cloud Text-to-Speech and Speech-to-Text, which need an API key from a Google Cloud project
  with those two APIs turned on. The key is sent only in a header.

A voice answers `(sound, content type)`, and ears answer the words heard, or None.

References: docs/DESIGN.md, sections 3 and 4
"""
from __future__ import annotations

import base64
import importlib.util
import io
import json
import math
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import wave
from pathlib import Path

RATE = 16000
TIMEOUT_S = 20


class ChimeVoice:
    """The stand-in voice: a short chime, longer for a longer line, as a 16 kHz WAV."""

    name = "a chime (stand-in)"

    def speak(self, text: str) -> tuple[bytes, str]:
        seconds = min(3.0, 0.3 + 0.05 * len(text.split()))
        frames = bytearray()
        for i in range(int(RATE * seconds)):
            t = i / RATE
            fade = min(1.0, t * 20, (seconds - t) * 20)
            tone = 880 if t < seconds / 2 else 660
            frames += struct.pack("<h", int(8000 * fade * math.sin(2 * math.pi * tone * t)))
        return wav_of_pcm(bytes(frames), RATE), "audio/wav"


class DeafEars:
    """The stand-in ears: they hear nothing, and say so."""

    name = "none (stand-in)"

    def hear(self, pcm: bytes, rate: int = RATE) -> str | None:
        return None


class PiperVoice:
    """Piper, run as its own program with a voice model: a WAV at the voice's rate, with no network.

    The program is the piper-tts package's (`python -m piper`) when it's installed, else a `piper`
    on PATH that takes `--model`.
    """

    name = "Piper"

    def __init__(self, voice_model: str | Path):
        self.command = PiperVoice.program()
        if self.command is None:
            raise RuntimeError("Piper isn't installed: neither the piper-tts package nor a piper program.")
        if not Path(voice_model).is_file():
            raise RuntimeError(f"There's no Piper voice model at {voice_model}.")
        self.voice_model = str(voice_model)

    @staticmethod
    def program() -> list[str] | None:
        if importlib.util.find_spec("piper") is not None:
            return [sys.executable, "-m", "piper"]
        found = shutil.which("piper")
        if found is None:
            return None
        try:
            said = subprocess.run([found, "--help"], capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
        return [found] if b"--model" in said.stdout + said.stderr else None

    @staticmethod
    def installed() -> bool:
        return PiperVoice.program() is not None

    def speak(self, text: str) -> tuple[bytes, str]:
        with tempfile.TemporaryDirectory(prefix="piper-") as folder:
            out = Path(folder) / "line.wav"
            subprocess.run(self.command + ["--model", self.voice_model, "--output_file", str(out)],
                           input=text.encode(), check=True, timeout=60,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            return out.read_bytes(), "audio/wav"


class VoskEars:
    """Vosk, with a model from its site: 16-bit mono samples in, words out, with no network."""

    name = "Vosk"

    def __init__(self, model_path: str | Path):
        import vosk  # an optional package: only these ears need it

        vosk.SetLogLevel(-1)
        if not Path(model_path).is_dir():
            raise RuntimeError(f"There's no Vosk model at {model_path}.")
        self._vosk = vosk
        self._model = vosk.Model(str(model_path))

    @staticmethod
    def installed() -> bool:
        try:
            import vosk  # noqa: F401
        except ImportError:
            return False
        return True

    def hear(self, pcm: bytes, rate: int = RATE) -> str | None:
        recogniser = self._vosk.KaldiRecognizer(self._model, rate)
        recogniser.AcceptWaveform(pcm)
        return json.loads(recogniser.FinalResult()).get("text", "").strip() or None


class CloudVoice:
    """Google Cloud Text-to-Speech, with an API key: a 16 kHz WAV."""

    name = "Google Cloud Text-to-Speech"
    URL = "https://texttospeech.googleapis.com/v1/text:synthesize"

    def __init__(self, key: str, language: str = "en-US", url: str = URL):
        self._key, self.language, self.url = key, language, url

    def speak(self, text: str) -> tuple[bytes, str]:
        body = {"input": {"text": text}, "voice": {"languageCode": self.language},
                "audioConfig": {"audioEncoding": "LINEAR16", "sampleRateHertz": RATE}}
        answer = _post_json(self.url, body, self._key)
        return base64.b64decode(answer["audioContent"]), "audio/wav"


class CloudEars:
    """Google Cloud Speech-to-Text, with an API key: 16-bit mono samples in, words out."""

    name = "Google Cloud Speech-to-Text"
    URL = "https://speech.googleapis.com/v1/speech:recognize"

    def __init__(self, key: str, language: str = "en-US", url: str = URL):
        self._key, self.language, self.url = key, language, url

    def hear(self, pcm: bytes, rate: int = RATE) -> str | None:
        body = {"config": {"encoding": "LINEAR16", "sampleRateHertz": rate, "languageCode": self.language},
                "audio": {"content": base64.b64encode(pcm).decode()}}
        answer = _post_json(self.url, body, self._key)
        words = [r["alternatives"][0]["transcript"] for r in answer.get("results", []) if r.get("alternatives")]
        return " ".join(w.strip() for w in words).strip() or None


def wav_of_pcm(pcm: bytes, rate: int) -> bytes:
    """16-bit mono samples as a WAV."""
    out = io.BytesIO()
    with wave.open(out, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(pcm)
    return out.getvalue()


def pcm_of_wav(sound: bytes) -> tuple[bytes, int]:
    """The samples of a 16-bit mono WAV, and its rate."""
    with wave.open(io.BytesIO(sound)) as w:
        if w.getsampwidth() != 2 or w.getnchannels() != 1:
            raise ValueError("Only 16-bit mono WAV is taken.")
        return w.readframes(w.getnframes()), w.getframerate()


def resample(pcm: bytes, rate: int, to: int = RATE) -> bytes:
    """16-bit mono samples at another rate, by straight lines between them."""
    s = struct.unpack(f"<{len(pcm) // 2}h", pcm)
    if rate == to or not s:
        return pcm
    n = int(len(s) * to / rate)
    out = []
    for i in range(n):
        x = i * rate / to
        j = int(x)
        a = s[j]
        b = s[j + 1] if j + 1 < len(s) else a
        out.append(int(a + (b - a) * (x - j)))
    return struct.pack(f"<{n}h", *out)


def _post_json(url: str, body: dict, key: str) -> dict:
    request = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "X-Goog-Api-Key": key})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_S) as answer:
            return json.load(answer)
    except urllib.error.HTTPError as e:
        try:
            said = json.load(e).get("error", {}).get("message", "")
        except ValueError:
            said = ""
        raise RuntimeError(f"Google Cloud refused the request ({e.code}){': ' + said if said else '.'}") from None
