"""A TLS key and a self-signed certificate for it, made with Python's standard library alone.

The key is RSA 2048, kept in a file and made only when there is none, so a server keeps its key
when its certificate is made again. The certificate is X.509 version 1, signed with SHA-256, and
made at every start. The app trusts the server by its key (`spki_sha256`), never by the
certificate, so a new certificate over the same key changes nothing for a paired app.

References: docs/DESIGN.md, section 1
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import secrets
from pathlib import Path

# -- DER, the few types a certificate needs --------------------------------------------------------


def _length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _length(len(body)) + body


def _integer(n: int) -> bytes:
    body = n.to_bytes(n.bit_length() // 8 + 1, "big")
    return _tlv(0x02, body)


def _sequence(*parts: bytes) -> bytes:
    return _tlv(0x30, b"".join(parts))


def _set(*parts: bytes) -> bytes:
    return _tlv(0x31, b"".join(parts))


def _oid(dotted: str) -> bytes:
    nums = [int(x) for x in dotted.split(".")]
    body = bytearray([40 * nums[0] + nums[1]])
    for n in nums[2:]:
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.insert(0, 0x80 | (n & 0x7F))
            n >>= 7
        body += bytes(chunk)
    return _tlv(0x06, bytes(body))


_NULL = b"\x05\x00"
_RSA = _sequence(_oid("1.2.840.113549.1.1.1"), _NULL)
_SHA256_RSA = _sequence(_oid("1.2.840.113549.1.1.11"), _NULL)
_SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def _name(common_name: str) -> bytes:
    return _sequence(_set(_sequence(_oid("2.5.4.3"), _tlv(0x0C, common_name.encode()))))


def _utc_time(t: dt.datetime) -> bytes:
    return _tlv(0x17, t.strftime("%y%m%d%H%M%SZ").encode())


def read_tlv(data: bytes, at: int = 0) -> tuple[int, int, int]:
    """The element at `at`: its tag, where its body starts, and where it ends."""
    tag = data[at]
    n = data[at + 1]
    start = at + 2
    if n & 0x80:
        size = n & 0x7F
        n = int.from_bytes(data[start:start + size], "big")
        start += size
    return tag, start, start + n


# -- RSA --------------------------------------------------------------------------------------------

_SMALL_PRIMES = [p for p in range(3, 2000, 2) if all(p % q for q in range(3, int(p ** 0.5) + 1, 2))]


def _probably_prime(n: int, rounds: int = 40) -> bool:
    if any(n % p == 0 for p in _SMALL_PRIMES):
        return n in _SMALL_PRIMES
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits: int, e: int) -> int:
    while True:
        p = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if (p - 1) % e and _probably_prime(p):
            return p


class RsaKey:
    """An RSA private key: its numbers, and what a certificate needs of it."""

    E = 65537

    def __init__(self, n: int, e: int, d: int, p: int, q: int):
        self.n, self.e, self.d, self.p, self.q = n, e, d, p, q

    @classmethod
    def generate(cls, bits: int = 2048) -> "RsaKey":
        while True:
            p, q = _prime(bits // 2, cls.E), _prime(bits // 2, cls.E)
            n = p * q
            if p != q and n.bit_length() == bits:
                d = pow(cls.E, -1, (p - 1) * (q - 1))
                return cls(n, cls.E, d, p, q)

    def private_der(self) -> bytes:
        """PKCS #1 RSAPrivateKey."""
        p, q, d = self.p, self.q, self.d
        return _sequence(_integer(0), _integer(self.n), _integer(self.e), _integer(d), _integer(p),
                         _integer(q), _integer(d % (p - 1)), _integer(d % (q - 1)),
                         _integer(pow(q, -1, p)))

    @classmethod
    def from_private_der(cls, der: bytes) -> "RsaKey":
        _, at, end = read_tlv(der)
        numbers = []
        while at < end:
            _, start, stop = read_tlv(der, at)
            numbers.append(int.from_bytes(der[start:stop], "big"))
            at = stop
        _, n, e, d, p, q = numbers[:6]
        return cls(n, e, d, p, q)

    def spki_der(self) -> bytes:
        """The SubjectPublicKeyInfo, which the app pins."""
        public = _sequence(_integer(self.n), _integer(self.e))
        return _sequence(_RSA, _tlv(0x03, b"\x00" + public))

    def sign_sha256(self, message: bytes) -> bytes:
        """RSASSA-PKCS1-v1_5 with SHA-256."""
        size = (self.n.bit_length() + 7) // 8
        t = _SHA256_DIGEST_INFO + hashlib.sha256(message).digest()
        em = b"\x00\x01" + b"\xff" * (size - len(t) - 3) + b"\x00" + t
        return pow(int.from_bytes(em, "big"), self.d, self.n).to_bytes(size, "big")


def certificate_der(key: RsaKey, common_name: str, days: int = 365) -> bytes:
    """A self-signed X.509 v1 certificate for `key`, good from an hour ago for `days`."""
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    name = _name(common_name)
    tbs = _sequence(
        _integer(secrets.randbits(63) | 1),
        _SHA256_RSA,
        name,
        _sequence(_utc_time(now - dt.timedelta(hours=1)), _utc_time(now + dt.timedelta(days=days))),
        name,
        key.spki_der(),
    )
    return _sequence(tbs, _SHA256_RSA, _tlv(0x03, b"\x00" + key.sign_sha256(tbs)))


def spki_of_certificate(cert_der: bytes) -> bytes:
    """The SubjectPublicKeyInfo inside a certificate, as its DER bytes."""
    _, at, _ = read_tlv(cert_der)               # Certificate
    _, at, tbs_end = read_tlv(cert_der, at)     # TBSCertificate
    fields = []
    while at < tbs_end:
        tag, start, stop = read_tlv(cert_der, at)
        fields.append((tag, at, stop))
        at = stop
    if fields and fields[0][0] == 0xA0:         # an explicit version, in v2 and v3
        fields = fields[1:]
    _, start, stop = fields[5]                  # serial, signature, issuer, validity, subject, spki
    return cert_der[start:stop]


def spki_sha256(cert_der: bytes) -> str:
    """The key's pin: the SHA-256 of the certificate's SubjectPublicKeyInfo, in lower-case hex."""
    return hashlib.sha256(spki_of_certificate(cert_der)).hexdigest()


def _pem(label: str, der: bytes) -> str:
    b64 = base64.b64encode(der).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def _unpem(text: str) -> bytes:
    body = "".join(line for line in text.splitlines() if line and not line.startswith("-----"))
    return base64.b64decode(body)


def key_and_certificate(folder: Path, common_name: str) -> tuple[Path, Path, str]:
    """The key in `folder` (made when there is none) and a new certificate for it.

    Returns the key file, the certificate file and the key's pin. The key file is readable by its
    owner only.
    """
    folder.mkdir(parents=True, exist_ok=True)
    key_file = folder / "key.pem"
    if key_file.exists():
        key = RsaKey.from_private_der(_unpem(key_file.read_text()))
    else:
        key = RsaKey.generate()
        key_file.touch(mode=0o600)
        key_file.write_text(_pem("RSA PRIVATE KEY", key.private_der()))
    cert = certificate_der(key, common_name)
    cert_file = folder / "certificate.pem"
    cert_file.write_text(_pem("CERTIFICATE", cert))
    return key_file, cert_file, spki_sha256(cert)
