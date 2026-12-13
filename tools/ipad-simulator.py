#!/usr/bin/env python3
"""Print the id of an available iPad simulator on the newest iOS runtime, for xcodebuild's
-destination. Reads `xcrun simctl list devices available --json` on stdin. Exits 1, saying why,
when there is none."""
import json
import re
import sys


def runtime_version(key: str) -> tuple[int, ...]:
    m = re.search(r"iOS-(\d+(?:-\d+)*)$", key)
    return tuple(int(n) for n in m.group(1).split("-")) if m else ()


def main() -> int:
    devices = json.load(sys.stdin).get("devices", {})
    for runtime in sorted((k for k in devices if runtime_version(k)), key=runtime_version, reverse=True):
        for device in devices[runtime]:
            if device.get("isAvailable", True) and device.get("name", "").startswith("iPad"):
                print(device["udid"])
                print(f"using {device['name']} on {runtime}", file=sys.stderr)
                return 0
    print("no iPad simulator is available on this machine", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
