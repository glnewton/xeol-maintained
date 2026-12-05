"""Package the original Xeol v1 schema and the separate evidence database."""

import argparse, contextlib, datetime, gzip, json, pathlib, shutil, sqlite3, tarfile, tempfile
from core import sha

XEOL_TABLES = frozenset({"id", "products", "cycles", "purls", "cpes", "vulns"})
XEOL_INDEXES = frozenset(
    {"idx_cpes_product", "idx_cycles_product", "idx_purls_product", "idx_vulns_product"}
)


def sqlite_schema(db):
    return db.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name"
    ).fetchall()


def quote_identifier(name):
    return '"' + name.replace('"', '""') + '"'


def project_scanner_database(path, built):
    with contextlib.closing(sqlite3.connect(path)) as db:
        schema = sqlite_schema(db)
        tables = {name for kind, name, _, _ in schema if kind == "table"}
        indexes = {name for kind, name, _, _ in schema if kind == "index"}
        if not (XEOL_TABLES <= tables and XEOL_INDEXES <= indexes):
            raise ValueError("candidate does not contain the Xeol v1 schema")
        if db.execute("SELECT schema_version FROM id").fetchall() != [(1,)]:
            raise ValueError("candidate must have exactly one schema-v1 ID record")

        # Drop indexes, triggers and views before their owning tables.
        for kind, name, _, sql in schema:
            if kind != "table" and sql is not None and name not in XEOL_INDEXES:
                db.execute(f"DROP {kind} {quote_identifier(name)}")
        for name in sorted(tables - XEOL_TABLES - {"sqlite_sequence"}):
            db.execute(f"DROP TABLE {quote_identifier(name)}")

        # The upstream Go store decodes NULL dates as year one. The stock
        # matcher treats that as expired even with eol_bool=false.
        db.execute(
            "UPDATE cycles SET eol = '9999-12-31' WHERE eol IS NULL AND eol_bool = 0"
        )
        db.execute("UPDATE id SET build_timestamp = ?", (built,))
        db.commit()
        db.execute("VACUUM")
        if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise ValueError("Xeol export failed SQLite integrity_check")


def package(release):
    release = pathlib.Path(release)
    full = release / "knowledge.db"
    scan = release / "1/xeol.db"
    if full.exists():
        raise ValueError("knowledge database already packaged")
    summary = json.loads((release / "summary.json").read_text())
    evidence = release / "package-evidence.db"
    evidence_inputs = release / "package-evidence-inputs.tar.gz"
    if "package_evidence_sha256" in summary:
        if not evidence.is_file() or sha(evidence) != summary["package_evidence_sha256"]:
            raise ValueError("package evidence database differs from build summary")
        if "package_evidence_inputs_sha256" in summary and (
            not evidence_inputs.is_file()
            or sha(evidence_inputs) != summary["package_evidence_inputs_sha256"]
        ):
            raise ValueError("package evidence inputs differ from build summary")
    elif evidence.exists():
        raise ValueError("package evidence database is not bound by the build summary")
    mapping_db = release / "mapping-evidence.db"
    mapping_facts = release / "mapping-evidence.json"
    mapping_hashes = None
    if mapping_db.exists():
        if not mapping_facts.is_file():
            raise ValueError("mapping evidence database has no mapping-evidence.json")
        mapping_hashes = {
            "mapping_evidence_sha256": sha(mapping_db),
            "mapping_input_sha256": sha(mapping_facts),
        }
    meta = json.loads((release / "1/metadata.json").read_text())
    historical_built = meta["built"]
    source_time = datetime.datetime.fromisoformat(summary["source_generated_at"])
    if source_time.tzinfo is None:
        raise ValueError("lifecycle source timestamp must include a time zone")
    meta["built"] = (
        source_time.astimezone(datetime.UTC).isoformat().replace("+00:00", "Z")
    )
    with tempfile.TemporaryDirectory(prefix=".package-", dir=release) as tmp:
        export = pathlib.Path(tmp) / "xeol.db"
        shutil.copyfile(scan, export)
        project_scanner_database(export, meta["built"])
        scan.replace(full)
        with contextlib.closing(sqlite3.connect(full)) as db, db:
            db.execute("create table dataset_metadata(key TEXT PRIMARY KEY,value TEXT)")
            db.execute("insert into dataset_metadata values ('kind','knowledge')")
            if "package_evidence_sha256" in summary:
                from package_evidence import import_database

                import_database(db, evidence)
            if mapping_hashes is not None:
                import mapping_evidence

                mapping_evidence.import_database(db, mapping_db)
        export.replace(scan)
    # Importing must not alter the sidecars; bind the exact bytes in the summary.
    if "package_evidence_sha256" in summary and sha(evidence) != summary[
        "package_evidence_sha256"
    ]:
        raise ValueError("package evidence database changed while packaging")
    if mapping_hashes is not None:
        if {
            "mapping_evidence_sha256": sha(mapping_db),
            "mapping_input_sha256": sha(mapping_facts),
        } != mapping_hashes:
            raise ValueError("mapping evidence changed while packaging")
        summary.update(mapping_hashes)
    meta["checksum"] = "sha256:" + sha(scan)
    (release / "1/metadata.json").write_text(json.dumps(meta, indent=2))
    with (release / "xeol-db.tar.gz").open("wb") as raw, gzip.GzipFile(
        filename="", fileobj=raw, mode="wb", mtime=0, compresslevel=6
    ) as comp, tarfile.open(fileobj=comp, mode="w") as tar:
        for name in ["xeol.db", "metadata.json"]:
            path = release / "1" / name
            info = tarfile.TarInfo(name)
            info.size = path.stat().st_size
            info.mode = 0o644
            info.mtime = 0
            with path.open("rb") as stream:
                tar.addfile(info, stream)
    with full.open("rb") as inp, (release / "knowledge.db.gz").open(
        "wb"
    ) as raw, gzip.GzipFile(
        filename="", fileobj=raw, mode="wb", mtime=0, compresslevel=6
    ) as out:
        shutil.copyfileobj(inp, out, 1024 * 1024)
    summary.update(
        scanner_built_at=meta["built"],
        historical_base_built_at=historical_built,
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=pathlib.Path)
    package(parser.parse_args().release)
