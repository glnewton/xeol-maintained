"""Separate the compact Xeol export from the complete current evidence store."""

import gzip, io, json, pathlib, shutil, sqlite3, tarfile
from core import sha

LARGE = [
    "vendor_lifecycle",
    "vendor_bridges",
    "distro_security",
    "distro_support",
    "distro_packages",
    "advisories",
    "advisory_packages",
    "feed_coverage",
    "registry_resources",
    "ubuntu_oval",
    "ubuntu_oval_packages",
    "ubuntu_oval_nodes",
    "ubuntu_oval_graph_coverage",
]


def package(release):
    release = pathlib.Path(release)
    full = release / "knowledge.db"
    scan = release / "1/xeol.db"
    if full.exists():
        raise ValueError("knowledge database already packaged")
    scan.replace(full)
    db = sqlite3.connect(full)
    db.execute("create table dataset_metadata(key TEXT PRIMARY KEY,value TEXT)")
    db.execute("insert into dataset_metadata values ('kind','knowledge')")
    db.commit()
    db.close()
    shutil.copy2(full, scan)
    db = sqlite3.connect(scan)
    for table in LARGE:
        db.execute("drop table " + table)
    db.execute("update dataset_metadata set value='scan-export' where key='kind'")
    db.commit()
    db.execute("vacuum")
    assert db.execute("pragma integrity_check").fetchone()[0] == "ok"
    db.close()
    meta = json.loads((release / "1/metadata.json").read_text())
    meta["checksum"] = "sha256:" + sha(scan)
    (release / "1/metadata.json").write_text(json.dumps(meta, indent=2))
    with (release / "xeol-db.tar.gz").open("wb") as raw, gzip.GzipFile(
        filename="", fileobj=raw, mode="wb", mtime=0, compresslevel=6
    ) as comp, tarfile.open(fileobj=comp, mode="w") as tar:
        for name in ["xeol.db", "metadata.json"]:
            b = (release / "1" / name).read_bytes()
            info = tarfile.TarInfo(name)
            info.size = len(b)
            info.mode = 0o644
            info.mtime = 0
            tar.addfile(info, io.BytesIO(b))
    with full.open("rb") as inp, (release / "knowledge.db.gz").open(
        "wb"
    ) as raw, gzip.GzipFile(
        filename="", fileobj=raw, mode="wb", mtime=0, compresslevel=6
    ) as out:
        shutil.copyfileobj(inp, out, 1024 * 1024)
    summary = json.loads((release / "summary.json").read_text())
    summary.update(
        database_sha256=sha(scan),
        knowledge_database_sha256=sha(full),
        knowledge_compressed_sha256=sha(release / "knowledge.db.gz"),
        archive_sha256=sha(release / "xeol-db.tar.gz"),
        scan_export_bytes=scan.stat().st_size,
        knowledge_database_bytes=full.stat().st_size,
    )
    (release / "summary.json").write_text(json.dumps(summary, indent=2))
    return summary


if __name__ == "__main__":
    import sys

    package(sys.argv[1])
