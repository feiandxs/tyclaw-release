"""Build evidence and flat archives for the helpers-v* shadow workflow."""

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path

SOURCE = Path("source")
BIN = SOURCE / "target/release"
DIST = Path("dist")
VERSION = os.environ["VERSION"]
TAG = f"helpers-v{VERSION}"
ORIGIN = {
    "version": VERSION,
    "tag": TAG,
    "sourceProject": "ty/tailos-core",
    "sourceSha": os.environ["SOURCE_SHA"],
    "workflowSha": os.environ["WORKFLOW_SHA"],
    "protocol": {"ocr": "stdio-line-v1", "windowsExec": 2},
}
TARGETS = {
    "linux-x64": "x86_64-unknown-linux-gnu",
    "linux-arm64": "aarch64-unknown-linux-gnu",
    "darwin-arm64": "aarch64-apple-darwin",
    "win32-x64": "x86_64-pc-windows-msvc",
}
WINDOWS = "win32-x64"
WINDOWS_FILES = [
    "tailos-ocr-worker.exe",
    "tailos-windows-sandbox-exec.exe",
    "tailos-windows-sandbox-setup.exe",
    "tailos-command-runner.exe",
]
LOCKS = ["Cargo.lock", "vendor/codex-windows-sandbox/Cargo.lock"]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, value):
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def checksum(path):
    return f"{sha(path.read_bytes())}  {path.name}\n"


def write_checksum(path):
    line = checksum(path)
    path.with_name(path.name + ".sha256").write_text(
        line, encoding="ascii", newline="\n"
    )
    print(line, end="")


def provenance(platform):
    def toml(path):
        return tomllib.loads((SOURCE / path).read_text(encoding="utf-8"))

    require(
        toml("Cargo.toml")["workspace"]["package"]["version"] == VERSION,
        "version mismatch",
    )
    toolchain = toml("rust-toolchain.toml")["toolchain"]["channel"]
    rustc = subprocess.check_output(["rustc", "-vV"], cwd=SOURCE, text=True)
    require(f"release: {toolchain}" in rustc.splitlines(), "wrong Rust toolchain")
    require(f"host: {TARGETS[platform]}" in rustc.splitlines(), "wrong native target")
    for lock in LOCKS:
        require(toml(lock)["package"], f"empty lock: {lock}")
    root = SOURCE / "tailos-ocr-worker/models/ocr-rs-2.4.0/ppocrv6-tiny"
    table = (root / "README.md").read_text(encoding="utf-8")
    models = dict(re.findall(r"\| `([\w.-]+)` \| [\d,]+ \| `([a-f0-9]{64})` \|", table))
    actual = {
        p.name: sha(p.read_bytes()) for p in root.iterdir() if p.name != "README.md"
    }
    require(len(models) == 4 and models == actual, "model checksum mismatch")
    return {
        **ORIGIN,
        "toolchain": toolchain,
        "locks": {name: sha((SOURCE / name).read_bytes()) for name in LOCKS},
        "models": models,
    }


def prepare(platform):
    from PIL import Image, ImageDraw, ImageFont

    write_json(Path("inputs.json"), provenance(platform))
    image = Image.new("RGB", (640, 130), "white")
    ImageDraw.Draw(image).text(
        (320, 65),
        "Hello OCR Worker",
        fill="black",
        font=ImageFont.load_default(size=54),
        anchor="mm",
    )
    image.save("ocr.png")


def names(platform):
    return WINDOWS_FILES if platform == WINDOWS else ["tailos-ocr-worker"]


def asset(platform):
    extension = "zip" if platform == WINDOWS else "tar.gz"
    return f"tailos-helpers-{VERSION}-{platform}.{extension}"


def check_architecture(data, platform):
    if platform in ("linux-x64", "linux-arm64"):
        valid = data[:6] == b"\x7fELF\x02\x01" and data[18:20] == (
            b">\0" if platform == "linux-x64" else b"\xb7\0"
        )
    elif platform == "darwin-arm64":
        valid = data[:8] == b"\xcf\xfa\xed\xfe\x0c\0\0\x01"
    elif platform == WINDOWS:
        offset = int.from_bytes(data[60:64], "little")
        valid = data[:2] == b"MZ" and data[offset : offset + 6] == b"PE\0\0\x64\x86"
    else:
        raise ValueError(f"unsupported platform: {platform}")
    require(valid, f"wrong binary architecture for {platform}")


def verify_archive(directory, platform):
    path = directory / asset(platform)
    sidecar = directory / (path.name + ".sha256")
    require(
        sidecar.read_text(encoding="ascii") == checksum(path), f"bad checksum: {path}"
    )
    files = {}
    if platform == WINDOWS:
        with zipfile.ZipFile(path) as archive:
            require(archive.namelist() == names(platform), "unexpected ZIP members")
            for item in archive.infolist():
                mode = item.external_attr >> 16
                require(
                    item.create_system == 3 and stat.S_ISREG(mode) and mode & 0o100,
                    "expected executable regular ZIP member",
                )
                data = archive.read(item)
                check_architecture(data, platform)
                files[item.filename] = sha(data)
    else:
        with tarfile.open(path, "r:gz") as archive:
            require(archive.getnames() == names(platform), "unexpected tar members")
            for item in archive:
                require(
                    item.isfile() and item.mode & 0o100,
                    "expected executable regular file",
                )
                data = archive.extractfile(item).read()
                check_architecture(data, platform)
                files[item.name] = sha(data)
    return {"asset": path.name, "sha256": sha(path.read_bytes()), "files": files}


def check_windows():
    setup = (BIN / "tailos-windows-sandbox-setup.exe").read_bytes()
    require(
        b"asInvoker" in setup and b"requestedExecutionLevel" in setup,
        "setup manifest missing",
    )
    for name in WINDOWS_FILES:
        imports = subprocess.check_output(
            ["llvm-readobj", "--coff-imports", BIN / name], text=True
        )
        libraries = re.findall(r"Name: (\S+\.dll)", imports, re.IGNORECASE)
        require(libraries, f"no imports found: {name}")
        print(name, libraries)
        require(
            not re.search(r"(?:vcruntime|msvcp)\d+|mnn\.dll", imports, re.IGNORECASE),
            "unexpected shared runtime",
        )
    request = {
        "version": 0,
        "program": "cmd.exe",
        "cwd": "C:\\",
        "sandboxMode": "read-only",
        "networkMode": "disabled",
        "proxyPort": 18923,
        "device": {
            "writableRoots": [],
            "readOnlyRoots": [],
            "deniedDirs": [],
            "protectedHostPaths": [],
            "toolPaths": [],
            "runtime": "C:/",
        },
        "sandboxHome": "C:\\",
    }
    result = subprocess.run(
        [BIN / "tailos-windows-sandbox-exec.exe"],
        input=json.dumps(request) + "\n",
        capture_output=True,
        check=False,
        text=True,
        timeout=15,
    )
    reply = json.loads(result.stdout)
    require(
        result.returncode == 2
        and reply["version"] == ORIGIN["protocol"]["windowsExec"]
        and reply["status"] == "error"
        and "unsupported sandbox protocol or proxy port" in reply["error"],
        "unexpected Windows exec protocol",
    )


def windows_zip(path):
    with zipfile.ZipFile(path, "w") as archive:
        for name in WINDOWS_FILES:
            # Unix unzip must identify each EXE as a regular file during cross-packaging.
            item = zipfile.ZipInfo(name)
            item.create_system = 3
            item.external_attr = (stat.S_IFREG | 0o755) << 16
            archive.writestr(
                item, (BIN / name).read_bytes(), compress_type=zipfile.ZIP_DEFLATED
            )


def package(platform):
    metadata = provenance(platform)
    require(
        metadata == json.loads(Path("inputs.json").read_text()),
        "inputs changed during build",
    )
    worker = BIN / names(platform)[0]
    if platform == WINDOWS:
        check_windows()
    elif platform == "darwin-arm64":
        subprocess.run(["otool", "-L", worker], check=True)
        subprocess.run(["vtool", "-show-build", worker], check=True)
    else:
        dependencies = subprocess.check_output(["ldd", worker], text=True)
        print(dependencies)
        require("not found" not in dependencies, "missing dynamic dependency")
        subprocess.run(["readelf", "--version-info", worker], check=True)
    subprocess.run(
        [sys.executable, SOURCE / "scripts/smoke_ocr.py", worker, "ocr.png"], check=True
    )
    DIST.mkdir(exist_ok=True)
    path = DIST / asset(platform)
    if platform == WINDOWS:
        windows_zip(path)
    else:
        with tarfile.open(path, "w:gz") as archive:
            archive.add(worker, worker.name)
    write_checksum(path)
    entry = verify_archive(DIST, platform)
    require(
        entry["files"]
        == {name: sha((BIN / name).read_bytes()) for name in names(platform)},
        "binary mismatch",
    )
    write_json(
        DIST / "metadata.json",
        {"source": metadata, "target": TARGETS[platform], "archive": entry},
    )


def manifest():
    source = None
    platforms = {}
    for platform, target in TARGETS.items():
        directory = Path("artifacts") / f"{TAG}-{platform}"
        metadata = json.loads((directory / "metadata.json").read_text(encoding="utf-8"))
        require(metadata["target"] == target, f"unexpected target: {platform}")
        if source is None:
            source = metadata["source"]
            require(
                all(source[k] == v for k, v in ORIGIN.items()),
                "wrong source or workflow",
            )
            require(
                re.fullmatch(r"\d+\.\d+\.\d+", source["toolchain"]),
                "invalid Rust toolchain",
            )
            require(
                set(source["locks"]) == set(LOCKS) and len(source["models"]) == 4,
                "missing inputs",
            )
            for digest in [*source["locks"].values(), *source["models"].values()]:
                require(re.fullmatch("[0-9a-f]{64}", digest), "invalid input checksum")
        require(metadata["source"] == source, "mixed build inputs")
        entry = verify_archive(directory, platform)
        require(entry == metadata["archive"], f"archive mismatch: {platform}")
        platforms[platform] = entry
    DIST.mkdir(exist_ok=True)
    path = DIST / "manifest.json"
    write_json(path, {**source, "platforms": platforms})
    write_checksum(path)


if __name__ == "__main__":
    if sys.argv[1] == "manifest":
        manifest()
    else:
        {"prepare": prepare, "package": package}[sys.argv[1]](os.environ["PLATFORM"])
