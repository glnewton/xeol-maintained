"""Generate a report bound to the current release and its actual validation."""

import datetime
import html
import json
import pathlib
import sqlite3
import urllib.parse

from core import sha
from restore import OUTPUTS

ROOT = pathlib.Path(__file__).resolve().parents[1]


def reproducibility_checked(release, proof):
    return set(proof) == set(OUTPUTS) and all(
        entry.get("identical") is True
        and entry.get("first") == sha(release / name)
        and entry.get("second") == entry.get("first")
        for name, entry in proof.items()
    )


# validation.json is bound to a release only through these summary hashes.
VALIDATION_BINDINGS = {
    "1/xeol.db": "database_sha256",
    "knowledge.db": "knowledge_database_sha256",
    "xeol-db.tar.gz": "archive_sha256",
}


def safe_href(target):
    """Allow relative links and absolute http(s) only; anything else is text."""
    if not isinstance(target, str) or not target:
        return None
    if any(ord(c) < 32 or c.isspace() for c in target):
        return None
    parsed = urllib.parse.urlsplit(target)
    if parsed.scheme:
        return target if parsed.scheme.lower() in ("https", "http") and parsed.netloc else None
    if target.startswith("//") or ":" in target.split("/", 1)[0]:
        return None
    return target


def link(label, target):
    label = html.escape(str(label))
    href = safe_href(target)
    if href is None:
        return label
    return '<a href="' + html.escape(href, quote=True) + '">' + label + "</a>"


def validation_bound(release, summary, validation):
    """validation.json counts only if it passed and the release hashes it
    recorded are still the release outputs (and the summary agrees)."""
    if validation.get("passed") is not True:
        return False
    recorded = validation.get("release_hashes")
    if not isinstance(recorded, dict):
        return False
    for name, key in VALIDATION_BINDINGS.items():
        path = release / name
        if not path.is_file():
            return False
        digest = sha(path)
        if recorded.get(name) != digest or summary.get(key) != digest:
            return False
    return True


def report(root=ROOT):
    root = pathlib.Path(root)
    pointer = json.loads((root / "latest.json").read_text())
    rel = pointer["release"]
    release = root / rel
    summary = json.loads((release / "summary.json").read_text())
    validation = json.loads((release / "validation.json").read_text())
    backlog = json.loads((release / "resource-backlog-summary.json").read_text())
    sources = json.loads((release / "sources-manifest.json").read_text())
    proof_path = root / "reproducibility.json"
    reproducible = (
        reproducibility_checked(release, json.loads(proof_path.read_text()))
        if proof_path.exists()
        else False
    )
    database = sqlite3.connect(
        (release / "knowledge.db").resolve().as_uri() + "?mode=ro", uri=True
    )
    try:
        from policy_coverage import measure

        coverage = {k: v for k, v in measure(database).items() if k != "policies"}
        vendors = dict(
            database.execute(
                "select vendor,count(*) from vendor_lifecycle group by vendor"
            )
        )
        signals = sum(
            len(json.loads(r[0]).get("signals", []))
            for r in database.execute("select payload from registry_resources")
        )
        feeds = database.execute("select count(*) from feed_coverage").fetchone()[0]
    finally:
        database.close()
    validation_ok = validation_bound(release, summary, validation)
    metrics = {
        "release": rel,
        "built_at": summary["packaged_at"],
        "lifecycle_source_generated_at": summary["source_generated_at"],
        "base_sha256": summary["base_sha256"],
        "scan_database_sha256": summary["database_sha256"],
        "knowledge_database_sha256": summary["knowledge_database_sha256"],
        "source_resources_retrieved": summary["resources"]["retrieved"],
        "source_exceptions": summary["resources"]["failed"],
        "source_exceptions_with_publisher_alternative": summary["resources"].get(
            "failed_with_publisher_alternative", 0
        ),
        "advisory_bulk_feeds": feeds,
        "current_project_policies": summary["current_products"],
        "vendor_lifecycle_rows": summary["counts"]["vendor_lifecycle"],
        "vendor_rows_by_publisher": vendors,
        "current_advisory_records": summary["counts"]["advisories"],
        "package_advisory_links": summary["counts"]["advisory_packages"],
        "debian_binary_source_rows": summary["counts"]["distro_packages"],
        "debian_source_security_records": summary["counts"]["distro_security"],
        "debian_support_exceptions": summary["counts"]["distro_support"],
        "ubuntu_oval_definitions": summary["counts"]["ubuntu_oval"],
        "ubuntu_oval_package_links": summary["counts"]["ubuntu_oval_packages"],
        "registry_identities": summary["counts"]["registry_resources"],
        "registry_deprecation_yank_signals": signals,
        "historical_mapping_rows_withheld": summary["counts"]["quarantine"],
        "all_validation_checks_pass": validation_ok,
        "validation_level": validation.get("validation_level", "unknown"),
        "byte_reproducible": reproducible,
        "policy_coverage": coverage,
        "remote_schedule": "Full data refresh is manual-only; durable data/evidence storage remains unconfigured.",
    }
    exceptions = []
    for record in sources:
        if "error" not in record:
            continue
        reason = "Source unavailable; no lifecycle fact inferred."
        if record.get("alternative_evidence"):
            reason = (
                "Scoped publisher alternative retained at "
                + record["alternative_evidence"]
                + "; original failure retained."
            )
        elif record["name"].startswith(("bitnami/", "rapidfort/")):
            reason = "Image/version and maintainer-policy evidence required; a missing endpoint does not establish EOL."
        elif record["name"] in ["registry/npm/next.body", "registry/npm/renovate.body"]:
            reason = "Latest-only metadata retained separately; full metadata exceeds the download bound."
        elif record["name"] == "registry/maven/org.apache.grails%2Fgrails.body":
            reason = "Published grails-core POM establishes the corrected artifact; unresolved coordinate withheld."
        exceptions.append(dict(record, resolution=reason))
    (release / "source-exceptions.json").write_text(
        json.dumps(exceptions, indent=2) + "\n"
    )
    (root / "completion-metrics.json").write_text(json.dumps(metrics, indent=2) + "\n")
    escape = html.escape

    def table(headers, rows):
        return (
            "<table><thead><tr>"
            + "".join("<th>" + escape(str(h)) + "</th>" for h in headers)
            + "</tr></thead><tbody>"
            + "".join(
                "<tr>"
                + "".join("<td>" + escape(str(v)) + "</td>" for v in row)
                + "</tr>"
                for row in rows
            )
            + "</tbody></table>"
        )

    downloads = [
        ("Compact scanner database", rel + "/xeol-db.tar.gz"),
        ("Knowledge database (gzip)", rel + "/knowledge.db.gz"),
        ("Exact rebuild inputs and builder", rel + "/release-evidence.tar.gz"),
        ("Contributor source", "artifacts/xeol-maintained-code.zip"),
        ("Linux amd64 scanner", "artifacts/xeol-maintained-linux-amd64.tar.gz"),
        ("Checksums", "artifacts/SHA256SUMS"),
    ]
    body = """<!doctype html><meta charset="utf-8"><title>Maintained Xeol release</title><style>body{font:17px/1.5 system-ui;max-width:1150px;margin:32px auto;padding:20px;color:#17212c}table{border-collapse:collapse;width:100%;font-size:14px}td,th{border:1px solid #d7dce2;padding:8px;text-align:left;overflow-wrap:anywhere}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#eef2f6;padding:16px}a{color:#005aa3}input{font:inherit;padding:8px;width:95%}</style><h1>Maintained Xeol release</h1>"""
    body += (
        "<p>Release <strong>"
        + escape(rel)
        + "</strong>, generated report "
        + escape(datetime.datetime.now(datetime.timezone.utc).isoformat())
        + ". Verified July foundation; current lifecycle generation "
        + escape(summary["source_generated_at"])
        + ". Each other source retains its own retrieval and publication times.</p>"
    )
    body += (
        "<h2>Downloads</h2><ul>"
        + "".join("<li>" + link(label, path) + "</li>" for label, path in downloads)
        + "</ul>"
    )
    body += "<h2>Coverage</h2>" + table(
        ["Measure", "Count"], [(k, v) for k, v in coverage.items() if k not in ["note"]]
    )
    body += (
        "<p>"
        + escape(coverage["note"])
        + " "
        + link(
            "Every policy and its remaining mapping gaps", rel + "/policy-coverage.csv"
        )
        + "</p>"
    )
    body += "<h2>Retained evidence</h2>" + table(
        ["Measure", "Count"], list(summary["counts"].items())
    )
    body += "<p>Upstream lifecycle, distributor maintenance, vendor entitlement, registry deprecation and vulnerability applicability are separate decisions. Native/Git advisory ranges and retained Jammy/Noble OVAL graphs have evaluators; missing context remains unknown. Legacy scanner vulnerability counts remain historical.</p>"
    body += (
        "<h2>Validation and restoration</h2><p>Release checks: "
        + str(sum(v is True for v in validation["checks"].values()))
        + "/"
        + str(len(validation["checks"]))
        + ". Bound to these release outputs and passed: "
        + str(validation_ok)
        + ". Validation level: "
        + escape(str(validation.get("validation_level", "unknown")))
        + ". Four-output byte reproducibility verified for this release: "
        + str(reproducible)
        + ". "
        + link("Actual validation results", rel + "/validation.json")
        + " · "
        + link("Build comparison", "reproducibility.json")
        + " · "
        + link("Input and code identity", rel + "/build-context.json")
        + "</p>"
    )
    commands = "\n".join(
        [
            "python src/query.py --db " + rel + "/knowledge.db product openvpn 2.5.0",
            "python src/query.py --db "
            + rel
            + "/knowledge.db package pkg:pypi/django@4.2.0",
            "bin/xeol assess --database " + rel + "/knowledge.db pkg:pypi/django@4.2.0",
            "python src/refresh.py",
        ]
    )
    body += (
        "<h2>Use</h2><pre>"
        + escape(commands)
        + "</pre><p>Decompress knowledge.db.gz before querying; import the compact archive with xeol db import. "
        + link("Usage and required context", "docs/APPLICABILITY.md")
        + "</p>"
    )
    body += (
        "<h2>Remaining work</h2><pre>"
        + escape(json.dumps(backlog, indent=2))
        + "</pre><p>Historical September bytes remain unrecovered. Unpublished policies, unverified identities, unsupported distributor scopes and entitlement evidence remain explicit. "
        + link("Issue register", "docs/KNOWN_ISSUES.md")
        + " · "
        + link("Full historical backlog", rel + "/resource-backlog.csv")
        + " · "
        + link("Source exceptions", rel + "/source-exceptions.json")
        + "</p>"
    )
    body += '<h2>Sources</h2><input id="filter" placeholder="Filter source names, status or URLs" aria-label="Filter sources"><table id="sources"><thead><tr><th>Source</th><th>Status</th><th>Retrieved</th><th>URL</th></tr></thead><tbody>'
    for record in sorted(sources, key=lambda r: r["name"]):
        body += (
            "<tr><td>"
            + escape(str(record["name"]))
            + "</td><td>"
            + escape(str(record.get("status", record.get("error", "unknown"))))
            + "</td><td>"
            + escape(str(record.get("retrieved_at") or ""))
            + "</td><td>"
            + link(record.get("url") or "", record.get("url"))
            + "</td></tr>"
        )
    body += '</tbody></table><script>document.querySelector("#filter").addEventListener("input",e=>{for(const r of document.querySelectorAll("#sources tbody tr"))r.hidden=!r.textContent.toLowerCase().includes(e.target.value.toLowerCase())})</script>'
    (root / "report.html").write_text(body)
    return metrics


if __name__ == "__main__":
    print(json.dumps(report(), indent=2))
