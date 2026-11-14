"""Pull digest-pinned, FROM-only image fixtures without Docker's layer build cache."""

import argparse
import hashlib
import pathlib
import re
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]


def prepare(scanner, crane):
    root = scanner.resolve() / "test/integration/testdata"
    cache = root / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    for directory in sorted(root.glob("image-*")):
        files = sorted(p for p in directory.rglob("*") if p.is_file())
        if files != [directory / "Dockerfile"]:
            raise ValueError("fixture needs an actual build: " + str(directory))
        content = files[0].read_bytes()
        match = re.fullmatch(rb"\s*FROM\s+([^\s]+@sha256:[0-9a-f]{64})\s*", content)
        if not match:
            raise ValueError("fixture must contain only a digest-pinned FROM")
        digest = hashlib.sha256(content).hexdigest()
        target = cache / (
            "stereoscope-fixture-" + directory.name + "-" + digest + ".tar"
        )
        if target.exists():
            print("Reuse " + target.name, flush=True)
            continue
        temporary = target.with_suffix(".pending")
        try:
            subprocess.run(
                [
                    crane,
                    "pull",
                    "--platform",
                    "linux/amd64",
                    match[1].decode(),
                    str(temporary),
                ],
                check=True,
            )
            temporary.replace(target)
        finally:
            temporary.unlink(missing_ok=True)
        print("Prepared " + target.name, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scanner", type=pathlib.Path, default=ROOT / "scanner")
    parser.add_argument("--crane", default=shutil.which("crane"))
    args = parser.parse_args()
    if not args.crane:
        parser.error(
            "install github.com/google/go-containerregistry/cmd/crane@v0.22.1 or pass --crane"
        )
    prepare(args.scanner, args.crane)
