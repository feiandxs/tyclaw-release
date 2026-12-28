"""Check the generated electron-builder manifest against the current R2 object."""

import re
import subprocess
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


def remote_version(uri, endpoint):
    result = subprocess.run(
        ["aws", "s3", "cp", uri, "-", "--endpoint-url", endpoint],
        capture_output=True,
        text=True,
    )
    if result.returncode == 0:
        return version(result.stdout)

    # Match the S3 operation and error code, never arbitrary message text.
    error = result.stderr.strip()
    missing = re.fullmatch(
        r"(?:fatal error: |download failed: .*? )?An error occurred "
        r"\((?:404|NoSuchKey|Not Found)\) when calling the "
        r"(?:HeadObject|GetObject) operation: .*",
        error,
    )
    if missing and not result.stdout:
        print(f"No stable feed at {uri}, allowing first publication")
        return None
    raise SystemExit(f"Failed to read stable feed {uri}: {error}")


if __name__ == "__main__":
    tag, candidate, uri, endpoint = sys.argv[1:]
    proposed = version(Path(candidate).read_text(encoding="utf-8"))
    if tag != "v" + ".".join(map(str, proposed)):
        raise SystemExit(f"{candidate} does not match {tag}")
    current = remote_version(uri, endpoint)
    if current is not None and proposed <= current:
        raise SystemExit(f"Refusing {tag} over stable {current}")
