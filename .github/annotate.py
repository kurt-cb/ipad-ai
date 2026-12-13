"""Put each failing test's traceback, or each compiler error, from a run's log on the check, as an
annotation beside the test's or the file's name. Nothing else from the log is put there.

    python .github/annotate.py unittest <log>
    python .github/annotate.py pytest <log>
    python .github/annotate.py xcode <log>
"""
import re
import sys


def escaped(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def unittest_failures(text: str):
    """unittest -v: each "FAIL: name" or "ERROR: name" block, up to the dashes that end its traceback."""
    for block in re.split(r"^={20,}$", text, flags=re.M):
        m = re.match(r"\s*(FAIL|ERROR): ([^\n]+)\n-{20,}\n(.*?)(?:\n-{20,}\n|\Z)", block, re.S)
        if m:
            yield f"{m.group(1)}: {m.group(2)}", m.group(3).strip()


def pytest_failures(text: str):
    """pytest: each test's section in FAILURES or ERRORS, up to the next section, and without the
    output it captured."""
    for part in re.findall(r"^=+ (?:FAILURES|ERRORS) =+$\n(.*?)(?=^=+ )", text, re.M | re.S):
        for m in re.finditer(r"^_{3,} (.+?) _{3,}$\n(.*?)(?=^_{3,} |\Z)", part, re.M | re.S):
            traceback = re.split(r"^-+ Captured .+ -+$", m.group(2), maxsplit=1, flags=re.M)[0]
            yield m.group(1), traceback.strip()


def xcode_failures(text: str):
    """xcodebuild: each compiler error, and each failed test's assertion, with its file and line."""
    for m in re.finditer(r"^(/[^:\n]+):(\d+)(?::\d+)?: error: (.+)$", text, re.M):
        yield f"{m.group(1).rsplit('/', 1)[-1]}:{m.group(2)}", m.group(3).strip()
    for m in re.finditer(r"^(\S+ \(.*\)): error: (.+)$|^error: (.+)$", text, re.M):
        yield "xcodebuild", (m.group(2) or m.group(3)).strip()


def main() -> int:
    kind, log = sys.argv[1], sys.argv[2]
    text = open(log, encoding="utf-8", errors="replace").read()
    found = {"unittest": unittest_failures, "pytest": pytest_failures, "xcode": xcode_failures}[kind](text)
    for name, traceback in found:
        print(f"::error title={escaped(name[:200])}::{escaped(traceback[-3000:])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
