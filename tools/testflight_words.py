#!/usr/bin/env python3
"""Say in plain words why signing or an upload to TestFlight failed, from xcodebuild's log, for the
failures whose fix is a person's: the app's record missing in App Store Connect, a build number
already used, an agreement not yet accepted, the App Store Connect key refused, or no certificate
or profile Xcode could use. Prints each as the check's annotation, and nothing for a log it doesn't
recognise.

    python3 tools/testflight_words.py <log> <bundle id>
"""
import re
import sys

KNOWN = [
    (re.compile(r"No suitable application records were found|Cannot determine the Apple ID from Bundle ID|"
                r"app record .{0,40}(?:not|could not be) found|No app record", re.I),
     "The app's record isn't in App Store Connect, so nothing was uploaded. The app's owner makes it "
     "there once: Apps, then the + button, then New App, with the bundle id {bundle}. Then run this "
     "job again."),
    (re.compile(r"bundle version must be higher|has already been used|Redundant Binary Upload", re.I),
     "App Store Connect already has a build with this number, so nothing was uploaded. The number is "
     "the run's number and its attempt, so re-running this job gives a new one."),
    (re.compile(r"accept the latest .{0,30}agreements?|agreement .{0,30}(?:missing|expired|not.{0,10}accepted)",
                re.I),
     "An agreement in App Store Connect waits to be accepted, so nothing was uploaded. The account's "
     "holder accepts it under Business, then runs this job again."),
    (re.compile(r"Cloud signing permission error|NOT_AUTHORIZED|Authentication credentials are missing or invalid|"
                r"(?:don't|do not|doesn't|does not) have (?:the )?(?:required )?(?:permission|access)|"
                r"insufficient (?:permissions|privileges)", re.I),
     "App Store Connect refused the job's key, so nothing was signed or uploaded. The key in the "
     "secrets ASC_KEY_P8, ASC_KEY_ID and ASC_ISSUER_ID must be current, with the Admin role, since "
     "signing makes certificates and profiles. The account's holder checks it under Users and "
     "Access, then Integrations, and runs this job again."),
    (re.compile(r"No signing certificate|doesn't include signing certificate|"
                r"maximum (?:allowed )?number of .{0,40}certificates|"
                r"No profiles? for '|No provisioning profiles? .{0,60}(?:found|matching)|"
                r"Automatic signing cannot (?:update|register)", re.I),
     "Xcode found no certificate or profile it could sign the app with, so nothing was uploaded. The "
     "account's holder checks Certificates, Identifiers & Profiles: the distribution certificate in "
     "the secret IOS_DIST_P12 must still be valid, the bundle id {bundle} registered, and room left "
     "for a development certificate. Then run this job again."),
]


def explain(log: str, bundle: str) -> list[str]:
    return [words.format(bundle=bundle) for pattern, words in KNOWN if pattern.search(log)]


def main() -> int:
    log = open(sys.argv[1], encoding="utf-8", errors="replace").read()
    for words in explain(log, sys.argv[2]):
        print(f"::error title=TestFlight::{words}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
