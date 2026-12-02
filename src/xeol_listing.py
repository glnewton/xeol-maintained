"""Generate a stock Xeol database listing for a packaged release."""

import argparse
import datetime
import json
import pathlib
import urllib.parse

from core import sha


def listing(release, archive_url):
    release = pathlib.Path(release)
    url = urllib.parse.urlsplit(archive_url)
    if url.scheme not in {"http", "https"} or not url.hostname or url.fragment:
        raise ValueError("archive URL must be an absolute HTTP(S) URL")
    metadata = json.loads((release / "1/metadata.json").read_text())
    summary = json.loads((release / "summary.json").read_text())
    built = datetime.datetime.fromisoformat(metadata["built"])
    if metadata["version"] != 1 or built.tzinfo is None:
        raise ValueError("expected time-zoned Xeol schema-v1 metadata")
    checksum = sha(release / "xeol-db.tar.gz")
    if checksum != summary["archive_sha256"]:
        raise ValueError("archive checksum does not match the release summary")
    return {
        "available": {
            "1": [
                {
                    "built": metadata["built"],
                    "version": 1,
                    "checksum": "sha256:" + checksum,
                    "url": archive_url,
                }
            ]
        }
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=pathlib.Path)
    parser.add_argument("--archive-url", required=True)
    args = parser.parse_args()
    print(json.dumps(listing(args.release, args.archive_url), indent=2))
