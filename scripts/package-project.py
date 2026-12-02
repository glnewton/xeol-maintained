"""Make a source-only handoff from a clean committed Git branch."""

import argparse
import gzip
import hashlib
import pathlib
import shutil
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE_PATHS = ("--", ".", ":(exclude)database")


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args], text=True).strip()


def package(out):
    if pathlib.Path(git("rev-parse", "--show-toplevel")).resolve() != ROOT:
        raise SystemExit("Run this script from the project's own Git checkout.")
    if git("status", "--porcelain", "--untracked-files=normal"):
        raise SystemExit("Commit or set aside non-ignored working-tree changes first.")
    branch = git("symbolic-ref", "--quiet", "--short", "HEAD")
    commit = git("rev-parse", "HEAD")
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".project-handoff-", dir=out) as temp:
        temp = pathlib.Path(temp)
        tar = temp / "xeol-maintained-code.tar.gz"
        with tar.open("wb") as raw, gzip.GzipFile(
            filename="", fileobj=raw, mode="wb", mtime=0
        ) as compressed:
            process = subprocess.Popen(
                [
                    "git",
                    "-C",
                    str(ROOT),
                    "archive",
                    "--format=tar",
                    "--prefix=xeol-maintained/",
                    commit,
                    *SOURCE_PATHS,
                ],
                stdout=subprocess.PIPE,
            )
            try:
                with process.stdout:
                    shutil.copyfileobj(process.stdout, compressed)
            finally:
                status = process.wait()
            if status:
                raise SystemExit("git archive failed")
        zip_path = temp / "xeol-maintained-code.zip"
        git(
            "archive",
            "--format=zip",
            "--prefix=xeol-maintained/",
            "--output=" + str(zip_path),
            commit,
            *SOURCE_PATHS,
        )
        bundle = temp / "xeol-maintained.bundle"
        git("bundle", "create", str(bundle), "HEAD", "refs/heads/" + branch)
        git("bundle", "verify", str(bundle))
        files = [tar, zip_path, bundle]
        lines = []
        for path in files:
            with path.open("rb") as stream:
                checksum = hashlib.file_digest(stream, "sha256").hexdigest()
            # Paths are relative to the repository root for sha256sum -c.
            try:
                label = (out / path.name).relative_to(ROOT).as_posix()
            except ValueError:
                label = str(out / path.name)
            lines.append(f"{checksum}  {label}\n")
        (temp / "project-SHA256SUMS").write_text("".join(lines))
        (temp / "PROJECT-HANDOFF.txt").write_text(
            f"Maintained Xeol code handoff\nCommit: {commit}\nBranch: {branch}\n\n"
            "Source archives include only committed project files, including docs,\n"
            "license, scanner patch, tests and examples. Datasets, source downloads,\n"
            "the compiled scanner, toolchains, caches and local Git configuration\n"
            "are excluded. This is a code handoff, not a full data release.\n\n"
            "The Git bundle preserves tracked database files and reachable history.\n\n"
            "Extract either source archive and enter xeol-maintained/, or clone:\n"
            "  git clone /path/to/xeol-maintained.bundle xeol-maintained\n"
            "  cd xeol-maintained\n"
            "  python -m unittest discover -s tests -v\n"
            "  python scripts/check-docs.py\n\n"
            "Start with README.md, CONTRIBUTING.md and docs/KNOWN_ISSUES.md.\n"
            "See docs/GETTING_STARTED.md for data installation/build instructions\n"
            "and docs/SHARING.md for separate evidence and data handoffs.\n"
        )
        for path in temp.iterdir():
            path.replace(out / path.name)
    print(f"Packaged {commit} ({branch}) into {out}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=pathlib.Path, default=ROOT / "artifacts")
    args = parser.parse_args()
    package(args.out)
