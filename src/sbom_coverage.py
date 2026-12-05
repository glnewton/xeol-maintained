"""Measure identifier and release-line coverage in a schema-v1 Xeol database."""

from collections import Counter, defaultdict
from datetime import date
import json
from pathlib import Path
import sqlite3

from core import choose_cycle, parse_cpe, parse_purl


def document_components(data):
    """Return the format and declared component occurrences, including nested CDX assemblies."""
    if not isinstance(data, dict):
        return None
    if data.get("bomFormat") == "CycloneDX":
        if not isinstance(data.get("components", []), list):
            raise ValueError("CycloneDX components must be an array")
        components = list(data.get("components", []))
        metadata = data.get("metadata", {})
        if not isinstance(metadata, dict):
            raise ValueError("CycloneDX metadata must be an object")
        if "component" in metadata:
            components.insert(0, metadata["component"])
        pending = list(reversed(components))
        flat = []
        while pending:
            item = pending.pop()
            flat.append(item)
            if isinstance(item, dict) and "components" in item:
                if not isinstance(item["components"], list):
                    raise ValueError("nested CycloneDX components must be an array")
                pending.extend(reversed(item["components"]))
        return "CycloneDX", flat
    if "spdxVersion" in data:
        if not str(data["spdxVersion"]).startswith("SPDX-2."):
            raise ValueError(f"unsupported SPDX version: {data['spdxVersion']}")
        name, components = "SPDX 2", data.get("packages", [])
    elif (
        isinstance(data.get("descriptor"), dict)
        and data["descriptor"].get("name") == "syft"
    ) or ("artifacts" in data and "artifactRelationships" in data and "source" in data):
        name, components = "Syft", data.get("artifacts")
    else:
        return None
    if not isinstance(components, list):
        raise ValueError(f"{name} package inventory must be an array")
    return name, components


def component_identifiers(component):
    identifiers = []
    for key in ("purl", "cpe"):
        if component.get(key):
            identifiers.append((key, component[key]))
    for entry in component.get("cpes") or []:
        identifiers.append(
            ("cpe", entry.get("cpe") if isinstance(entry, dict) else entry)
        )
    for ref in component.get("externalRefs") or []:
        if not isinstance(ref, dict):
            continue
        kind = ref.get("referenceType")
        if kind in ("purl", "cpe22Type", "cpe23Type"):
            identifiers.append(
                ("purl" if kind == "purl" else "cpe", ref.get("referenceLocator"))
            )
    return identifiers


def identity(kind, value):
    if not isinstance(value, str) or not value:
        raise ValueError("identifier must be a nonempty string")
    if kind == "purl":
        parsed = parse_purl(value)
        return parsed["identity"], parsed["version"]
    parsed = parse_cpe(value)
    version = parsed["version"]
    if version and any(char in version for char in "*?"):
        raise ValueError("CPE version patterns do not identify an installed version")
    return parsed["identities"][0], version


class CoverageIndex:
    def __init__(self, db):
        self.db = db
        metadata = db.execute(
            "SELECT schema_version, build_timestamp FROM id"
        ).fetchall()
        if len(metadata) != 1 or metadata[0][0] != 1:
            raise ValueError("expected a Xeol schema-v1 database")
        self.built = metadata[0][1]
        self.owners = defaultdict(set)
        for table, kind in (("purls", "purl"), ("cpes", "cpe")):
            for raw, pid in db.execute(f"SELECT {kind}, product_id FROM {table}"):
                try:
                    key, version = identity(kind, raw)
                except ValueError:
                    continue
                self.owners[key, version].add(pid)
        self.products = {}
        self.cycles = {}

    def assess(self, component):
        if not isinstance(component, dict):
            return {"name": None, "coverage": "invalid_component"}
        version = component.get("version", component.get("versionInfo"))
        if version == "NOASSERTION":
            version = None
        row = {
            "name": component.get("name"),
            "ref": component.get("bom-ref")
            or component.get("SPDXID")
            or component.get("id"),
            "version": version,
            "identifiers": [],
        }
        if version is not None and not isinstance(version, str):
            return dict(
                row, coverage="invalid_component", reason="version must be a string"
            )
        if any(
            component.get(k) is not None and not isinstance(component[k], list)
            for k in ("cpes", "externalRefs")
        ):
            return dict(
                row,
                coverage="invalid_component",
                reason="identifier references must be arrays",
            )
        owners = set()
        versions = {version} if version else set()
        valid = 0
        for kind, value in component_identifiers(component):
            evidence = {"type": kind, "value": value}
            row["identifiers"].append(evidence)
            try:
                key, embedded = identity(kind, value)
            except ValueError as exc:
                evidence["error"] = str(exc)
                continue
            valid += 1
            if embedded:
                versions.add(embedded)
            matches = set(self.owners.get((key, None), ()))
            if embedded or version:
                matches.update(self.owners.get((key, embedded or version), ()))
            evidence["product_ids"] = sorted(matches)
            owners.update(matches)
        if not row["identifiers"]:
            return dict(row, coverage="missing_identifier")
        if not valid:
            return dict(row, coverage="invalid_identifier")
        if not owners:
            return dict(row, coverage="unmapped_identifier")
        if len(owners) != 1:
            return dict(row, coverage="ambiguous_product")
        pid = next(iter(owners))
        if pid not in self.products:
            product = self.db.execute(
                "SELECT name,permalink FROM products WHERE id=?", (pid,)
            ).fetchone()
            if product is None:
                raise ValueError(f"database identifier refers to missing product {pid}")
            self.products[pid] = {
                "id": pid,
                "name": product[0],
                "reference": product[1],
            }
            groups = defaultdict(set)
            for label, end, flag in self.db.execute(
                "SELECT release_cycle,eol,eol_bool FROM cycles WHERE product_id=?",
                (pid,),
            ):
                groups[label].add((end, flag))
            self.cycles[pid] = groups
        row["product"] = self.products[pid]
        groups = self.cycles[pid]
        if len(versions) > 1:
            return dict(row, coverage="conflicting_version")
        if not groups:
            return dict(row, coverage="no_lifecycle_cycles")
        if not versions:
            return dict(row, coverage="missing_version")
        row["version"] = next(iter(versions))
        match = choose_cycle(
            row["version"], [{"release_cycle": label} for label in groups]
        )
        if not match:
            return dict(row, coverage="no_matching_cycle")
        label = match["release_cycle"]
        row["cycle"] = label
        statements = groups[label]
        if len(statements) != 1:
            return dict(row, coverage="conflicting_cycle_data")
        end, flag = next(iter(statements))
        try:
            has_date = isinstance(end, str) and date.fromisoformat(end[:10]) != date.min
        except ValueError:
            has_date = False
        if not has_date and flag not in (0, 1):
            return dict(row, coverage="missing_cycle_data")
        return dict(
            row,
            coverage="covered",
            cycle_eol=end if has_date else None,
            cycle_eol_flag=flag,
        )


def summary(rows):
    counts = Counter()
    matched = 0
    for row in rows:
        counts[row["coverage"]] += 1
        matched += "product" in row
    total = sum(counts.values())
    return {
        "total": total,
        "covered": counts["covered"],
        "covered_percent": round(counts["covered"] * 100 / total, 2) if total else None,
        "identity_matched": matched,
        "by_outcome": dict(sorted(counts.items())),
    }


def inspect_files(db_path, inputs):
    files = {}
    errors = []
    for arg in inputs:
        path = Path(arg)
        if path.is_dir():
            candidates = sorted(
                p
                for p in path.rglob("*")
                if p.is_file() and p.suffix.lower() == ".json"
            )
            if not candidates:
                errors.append(
                    {"file": str(path), "error": "directory contains no JSON files"}
                )
            for candidate in candidates:
                files.setdefault(candidate.resolve(), False)
        else:
            files[path.resolve()] = True
    db = sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        index = CoverageIndex(db)
        documents = []
        skipped = []
        for path, explicit in files.items():
            try:
                parsed = document_components(json.loads(path.read_bytes()))
                if parsed is None:
                    if explicit:
                        raise ValueError("unrecognized SBOM format")
                    skipped.append(str(path))
                    continue
                name, components = parsed
                rows = [index.assess(component) for component in components]
                documents.append(
                    dict(
                        file=str(path),
                        format=name,
                        summary=summary(rows),
                        components=rows,
                    )
                )
            except (OSError, ValueError, RecursionError) as exc:
                errors.append({"file": str(path), "error": str(exc)})
        if not documents and not errors:
            errors.append({"error": "no supported SBOM documents found"})
        return {
            "database": str(db_path),
            "database_built": index.built,
            "summary": summary(row for doc in documents for row in doc["components"]),
            "documents": documents,
            "skipped_json": skipped,
            "errors": errors,
        }
    finally:
        db.close()
