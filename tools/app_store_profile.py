#!/usr/bin/env python3
"""Find or make the App Store profile that signs the app, through the App Store Connect API, and
install it where Xcode reads profiles.

The profile is for one bundle id and one distribution certificate, the one the job signs with. An
active, unexpired profile that holds that certificate is used; otherwise a new one is made. Nothing
else in the account is changed, and no development certificate is ever needed.

    ASC_KEY_ID=… ASC_ISSUER_ID=… python3 tools/app_store_profile.py \\
        --key AuthKey.p8 --certificate distribution.pem --bundle-id org.example.app

Prints `PROFILE_NAME=…` and `PROFILE_UUID=…`, for the job's environment. A failure is printed as the
check's annotation, in words, and the exit status is 1.

References: https://developer.apple.com/documentation/appstoreconnectapi
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import re
import subprocess
import traceback
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

API = "https://api.appstoreconnect.apple.com"
# How long one answer may take, and how many times the job asks before it says App Store Connect
# didn't answer.
READ_TIMEOUT_S = 90
TRIES = 3
PROFILE_TYPE = "IOS_APP_STORE"
DISTRIBUTION_TYPES = "DISTRIBUTION,IOS_DISTRIBUTION"
# Where Xcode reads installed profiles: the first since Xcode 16, the second before it.
PROFILE_FOLDERS = ("Library/Developer/Xcode/UserData/Provisioning Profiles", "Library/MobileDevice/Provisioning Profiles")

Api = Callable[[str, str, "dict | None"], dict]


class Unanswered(Exception):
    """App Store Connect didn't answer, or said it couldn't just now: worth asking again."""


class Refused(Exception):
    """Why the profile couldn't be had, in words, and what to do about it."""

    def __init__(self, words: str, fix: str) -> None:
        super().__init__(words)
        self.words = words
        self.fix = fix


# -- the API's token ------------------------------------------------------------------------------


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def raw_signature(der: bytes) -> bytes:
    """An ECDSA signature as JWT carries it, r and s of 32 bytes each, from the DER that openssl gives."""
    if len(der) < 8 or der[0] != 0x30:
        raise ValueError("not a DER signature")
    i = 2
    parts = []
    for _ in range(2):
        if der[i] != 0x02:
            raise ValueError("not a DER signature")
        n = der[i + 1]
        value = der[i + 2:i + 2 + n].lstrip(b"\0")
        if len(value) > 32:
            raise ValueError("not a P-256 signature")
        parts.append(value.rjust(32, b"\0"))
        i += 2 + n
    return parts[0] + parts[1]


def token(key_path: Path, key_id: str, issuer: str, now: float | None = None) -> str:
    """A token for the API, good for 15 minutes, signed with the API key (ES256)."""
    now = int(time.time() if now is None else now)
    header = {"alg": "ES256", "kid": key_id, "typ": "JWT"}
    payload = {"iss": issuer, "iat": now, "exp": now + 15 * 60, "aud": "appstoreconnect-v1"}
    signing_input = f"{_b64url(json.dumps(header).encode())}.{_b64url(json.dumps(payload).encode())}"
    der = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(key_path)], input=signing_input.encode(),
                         capture_output=True, check=True).stdout
    return f"{signing_input}.{_b64url(raw_signature(der))}"


def http_api(bearer: str, timeout: float = READ_TIMEOUT_S) -> Api:
    """The API, asked over HTTPS. A refusal is raised in Apple's own words; no answer, or a busy or
    failing server, is raised as Unanswered."""

    def ask(method: str, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(API + path, data=data, method=method)
        request.add_header("Authorization", f"Bearer {bearer}")
        if data is not None:
            request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as answer:
                return json.load(answer)
        except urllib.error.HTTPError as e:
            if e.code == 429 or e.code >= 500:
                raise Unanswered(f"it answered {e.code}") from None
            raise refusal(e.code, e.read()) from None
        except urllib.error.URLError as e:
            raise Unanswered(f"it couldn't be reached ({e.reason})") from None
        except TimeoutError:
            raise Unanswered(f"it didn't answer within {timeout:.0f} s") from None
        except ConnectionError as e:
            raise Unanswered(f"the connection broke ({e})") from None

    return ask


def refusal(status: int, body: bytes) -> Refused:
    try:
        errors = json.loads(body).get("errors") or []
    except (ValueError, AttributeError):
        errors = []
    said = "; ".join(e.get("detail") or e.get("title") or "" for e in errors if isinstance(e, dict)).strip("; ")
    words = f"App Store Connect refused the job's request ({status}): {said or 'it said nothing more'}."
    if status in (401, 403):
        return Refused(words, "The key in the secrets ASC_KEY_P8, ASC_KEY_ID and ASC_ISSUER_ID must be current, "
                              "with a role that may make profiles, such as the Admin role. The account's holder "
                              "checks it under Users and Access, then Integrations, and runs this job again.")
    return Refused(words, "Run this job again. If it says the same, the account's holder reads it in Certificates, "
                          "Identifiers & Profiles.")


# -- the profile ----------------------------------------------------------------------------------


def certificate_der(pem: str) -> bytes:
    """The first certificate in a PEM text, as DER."""
    lines = pem.splitlines()
    try:
        start = lines.index("-----BEGIN CERTIFICATE-----")
        end = lines.index("-----END CERTIFICATE-----", start)
    except ValueError:
        raise Refused("The distribution certificate couldn't be read from the job's keychain.",
                      "The secret IOS_DIST_P12 must hold the Apple Distribution certificate and its key.") from None
    return base64.b64decode("".join(lines[start + 1:end]))


def _expired(attributes: dict, now: dt.datetime) -> bool:
    when = attributes.get("expirationDate")
    if not when:
        return False
    for form in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            expires = dt.datetime.strptime(when, form)
        except ValueError:
            continue
        return expires <= now + dt.timedelta(days=1)
    return True


def _xcode_managed(attributes: dict) -> bool:
    """A profile Xcode manages, which manual signing refuses."""
    content = base64.b64decode(attributes.get("profileContent") or "")
    return re.search(rb"<key>IsXcodeManaged</key>\s*<true\s*/>", content) is not None


def _query(path: str, **params: str) -> str:
    return f"{path}?{urllib.parse.urlencode(params)}"


def find_or_make(api: Api, bundle: str, certificate: bytes, now: dt.datetime | None = None) -> dict:
    """The App Store profile for `bundle` that holds `certificate`: one already active, or a new one.
    Returns the profile's attributes."""
    now = now or dt.datetime.now(dt.timezone.utc)
    certificates = api("GET", _query("/v1/certificates", **{"filter[certificateType]": DISTRIBUTION_TYPES,
                                                             "limit": "200"}), None)
    mine = [c["id"] for c in certificates.get("data", [])
            if base64.b64decode(c.get("attributes", {}).get("certificateContent") or "") == certificate]
    if not mine:
        raise Refused("The distribution certificate in the secret IOS_DIST_P12 isn't one of the account's.",
                      "The account's holder checks Certificates in the developer account: it may have been revoked "
                      "or have expired. A new one goes into IOS_DIST_P12.")
    certificate_id = mine[0]

    bundles = api("GET", _query("/v1/bundleIds", **{"filter[identifier]": bundle, "limit": "200"}), None)
    found = [b["id"] for b in bundles.get("data", []) if b.get("attributes", {}).get("identifier") == bundle]
    if not found:
        raise Refused(f"The bundle id {bundle} isn't registered in the account.",
                      f"The account's holder registers it under Identifiers, as an explicit App ID: {bundle}.")
    bundle_id = found[0]

    profiles = api("GET", _query(f"/v1/bundleIds/{bundle_id}/profiles", limit="200"), None)
    for profile in profiles.get("data", []):
        attributes = profile.get("attributes", {})
        if (attributes.get("profileType") != PROFILE_TYPE or attributes.get("profileState") != "ACTIVE"
                or _expired(attributes, now) or _xcode_managed(attributes)):
            continue
        holds = api("GET", _query(f"/v1/profiles/{profile['id']}/certificates", limit="200"), None)
        if any(c.get("id") == certificate_id for c in holds.get("data", [])):
            return attributes

    made = api("POST", "/v1/profiles", {"data": {
        "type": "profiles",
        "attributes": {"name": f"{bundle} App Store {now:%Y%m%d-%H%M%S}", "profileType": PROFILE_TYPE},
        "relationships": {
            "bundleId": {"data": {"type": "bundleIds", "id": bundle_id}},
            "certificates": {"data": [{"type": "certificates", "id": certificate_id}]},
        },
    }})
    return made["data"]["attributes"]


def find_or_make_trying(api: Api, bundle: str, certificate: bytes, tries: int = TRIES,
                        wait: Callable[[float], None] = time.sleep, now: dt.datetime | None = None) -> dict:
    """find_or_make, asked again after a growing pause when App Store Connect doesn't answer. Each try
    starts by listing, so a profile that a try made before its answer was lost is found, not made
    twice."""
    for attempt in range(1, tries + 1):
        try:
            return find_or_make(api, bundle, certificate, now)
        except Unanswered as e:
            if attempt == tries:
                raise Refused(f"App Store Connect didn't answer the job, in {tries} tries: on the last, {e}.",
                              "Run this job again later: Apple's API may be slow or down just now "
                              "(https://developer.apple.com/system-status/).") from None
            wait(10 * 2 ** (attempt - 1))
    raise AssertionError("not reached")


def install(attributes: dict, home: Path) -> list[Path]:
    """Write the profile where Xcode reads it. Returns the files written."""
    content = base64.b64decode(attributes["profileContent"])
    written = []
    for folder in PROFILE_FOLDERS:
        path = home / folder / f"{attributes['uuid']}.mobileprovision"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        written.append(path)
    return written


def main(argv: list[str] | None = None, sign: Callable[[Path, str, str], str] = token,
         connect: Callable[[str], Api] = http_api, wait: Callable[[float], None] = time.sleep) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--key", type=Path, required=True, help="the App Store Connect API key (.p8)")
    p.add_argument("--certificate", type=Path, required=True, help="the distribution certificate, as PEM")
    p.add_argument("--bundle-id", required=True)
    p.add_argument("--home", type=Path, default=Path.home())
    args = p.parse_args(argv)
    try:
        key_id, issuer = os.environ.get("ASC_KEY_ID", ""), os.environ.get("ASC_ISSUER_ID", "")
        if not key_id or not issuer:
            raise Refused("The job has no App Store Connect key id or issuer id.",
                          "The repository's owner sets the secrets ASC_KEY_ID and ASC_ISSUER_ID in its testflight "
                          "environment.")
        try:
            bearer = sign(args.key, key_id, issuer)
        except (subprocess.CalledProcessError, ValueError, OSError):
            raise Refused("The App Store Connect key couldn't sign a request.",
                          "The secret ASC_KEY_P8 must be the key's whole text, its BEGIN and END lines "
                          "included.") from None
        attributes = find_or_make_trying(connect(bearer), args.bundle_id, certificate_der(args.certificate.read_text()),
                                         wait=wait)
        install(attributes, args.home)
    except Refused as e:
        print(f"::error title=Signing::{e.words} {e.fix}")
        return 1
    except Exception as e:  # noqa: BLE001 - any other failure is said in words; its traceback goes to the log
        traceback.print_exc()
        print(f"::error title=Signing::The App Store profile couldn't be found or made: {type(e).__name__}: "
              f"{str(e)[:200] or 'no more was said'}. Run this job again.")
        return 1
    print(f"PROFILE_NAME={attributes['name']}")
    print(f"PROFILE_UUID={attributes['uuid']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
