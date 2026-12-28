"""Check the generated electron-builder manifest against the current R2 object."""

import re
import sys
from pathlib import Path


def version(manifest):
    fields = [line for line in manifest.splitlines() if line.startswith("version:")]
    if len(fields) != 1:
        raise SystemExit("Expected one top-level version")
    match = re.fullmatch(r"""version:[ \t]+(['"]?)([0-9]+\.[0-9]+\.[0-9]+)\1[ \t]*""", fields[0])
    if not match:
        raise SystemExit("Invalid stable version field")
    return tuple(map(int, match[2].split(".")))


if __name__ == "__main__":
    tag, candidate = sys.argv[1:]
    current = version(sys.stdin.read())
    proposed = version(Path(candidate).read_text(encoding="utf-8"))
    if tag != "v" + ".".join(map(str, proposed)):
        raise SystemExit(f"{candidate} does not match {tag}")
    if proposed <= current:
        raise SystemExit(f"Refusing {tag} over stable {current}")
