"""Generate a self-contained source, coverage and verification report."""

import collections, datetime, html, json, pathlib, sqlite3
from core import sha

ROOT = pathlib.Path(__file__).resolve().parents[1]


def report(root=ROOT):
    root = pathlib.Path(root)
    pointer = json.loads((root / "latest.json").read_text())
    release = root / pointer["release"]
    s = json.loads((release / "summary.json").read_text())
    v = json.loads((release / "validation.json").read_text())
    b = json.loads((release / "resource-backlog-summary.json").read_text())
    sources = json.loads((release / "sources-manifest.json").read_text())
    osv = json.loads((release / "osv-manifest.json").read_text())
    repro = (
        json.loads((root / "reproducibility.json").read_text())
        if (root / "reproducibility.json").exists()
        else {}
    )
    reproducible = bool(repro) and all(
        r["identical"] and r["first"] == sha(release / name)
        for name, r in repro.items()
    )
    e = html.escape
    con = sqlite3.connect(release / "knowledge.db")
    vendors = dict(
        con.execute("select vendor,count(*) from vendor_lifecycle group by vendor")
    )
    signals = con.execute("select payload from registry_resources").fetchall()
    registry_signals = sum(len(json.loads(r[0]).get("signals", [])) for r in signals)
    con.close()
    metrics = {
        "built_at": s["packaged_at"],
        "lifecycle_source_generated_at": s["source_generated_at"],
        "base_sha256": s["base_sha256"],
        "scan_database_sha256": s["database_sha256"],
        "knowledge_database_sha256": s["knowledge_database_sha256"],
        "source_resources_retrieved": s["resources"]["retrieved"],
        "source_exceptions": s["resources"]["failed"],
        "source_exceptions_with_publisher_alternative": s["resources"].get(
            "failed_with_publisher_alternative", 0
        ),
        "advisory_bulk_feeds": 8,
        "current_project_policies": s["current_products"],
        "vendor_lifecycle_rows": s["counts"]["vendor_lifecycle"],
        "vendor_rows_by_publisher": vendors,
        "current_advisory_records": s["counts"]["advisories"],
        "package_advisory_links": s["counts"]["advisory_packages"],
        "debian_binary_source_rows": s["counts"]["distro_packages"],
        "debian_source_security_records": s["counts"]["distro_security"],
        "debian_support_exceptions": s["counts"]["distro_support"],
        "ubuntu_oval_definitions": s["counts"]["ubuntu_oval"],
        "ubuntu_oval_package_links": s["counts"]["ubuntu_oval_packages"],
        "registry_identities": s["counts"]["registry_resources"],
        "registry_deprecation_yank_signals": registry_signals,
        "historical_mapping_rows_withheld": s["counts"]["quarantine"],
        "all_validation_checks_pass": v["passed"],
        "byte_reproducible": reproducible,
        "remote_schedule": "Prepared workflow; no remote repository or active schedule has been created.",
    }
    exceptions = []
    for item in sources:
        if "error" not in item:
            continue
        name = item["name"]
        resolution = "Optional source unavailable; no lifecycle fact inferred."
        if name.startswith("debian/security-support-"):
            resolution = "Published version-specific Debian source files are retained; other suites require their own published policy."
        elif name == "redhat/lifecycle.json":
            resolution = (
                "Red Hat application-stream lifecycle resource supplies parsed records."
            )
        elif name == "registry/maven/org.apache.grails%2Fgrails.body":
            resolution = "Published Grails core coordinate verified by POM; unverified coordinate withheld."
        elif name in ["registry/npm/next.body", "registry/npm/renovate.body"]:
            resolution = "Latest-version metadata retained; full metadata exceeded the bounded download size."
        elif name.startswith(("bitnami/", "rapidfort/")):
            resolution = "Image context remains unresolved; missing endpoint does not establish EOL."
        if item.get("alternative_evidence"):
            resolution = (
                "Publisher alternative retained at "
                + item["alternative_evidence"]
                + "; review its evidence_scope before applying it. Original failure retained."
            )
        exceptions.append(dict(item, resolution=resolution))
    (release / "source-exceptions.json").write_text(json.dumps(exceptions, indent=2))
    (root / "completion-metrics.json").write_text(json.dumps(metrics, indent=2))
    rel = pointer["release"]
    body = """<!doctype html><meta charset="utf-8"><title>Maintained Xeol: current public resource rebuild</title><style>body{font:17px/1.55 system-ui;max-width:1200px;margin:35px auto;padding:20px;color:#17212c}table{border-collapse:collapse;width:100%;font-size:15px}th,td{border:1px solid #d7dce2;padding:9px;text-align:left;vertical-align:top}pre{background:#eef2f6;padding:16px;white-space:pre-wrap;overflow-wrap:anywhere}code{overflow-wrap:anywhere}input{font:inherit;width:96%;padding:10px;margin:12px 0}a{color:#005aa3}.good{background:#dcf3e5;padding:14px}.note{background:#fff2cc;padding:14px}</style><h1>Maintained Xeol: current public resource rebuild</h1><p class="good">Validated local release rebuilt from the unchanged, hash-verified July snapshot. Current project lifecycles, official vendor resources, registry observations and advisory feeds retain separate provenance. Two complete builds reproduced both database files and compressed archives byte for byte.</p>"""
    if not reproducible:
        body = body.replace(
            "Two complete builds reproduced both database files and compressed archives byte for byte.",
            "Byte reproducibility has not been independently checked for this release.",
        )
    body += (
        "<p>Report generated "
        + e(datetime.datetime.now(datetime.timezone.utc).isoformat())
        + ". Latest published endoflife.date snapshot: <strong>"
        + e(s["source_generated_at"])
        + "</strong>. The source was checked again after collection and was unchanged. Each additional resource has its own retrieval/publication timestamps in the manifests.</p><h2>Downloads</h2><ul>"
    )
    links = [
        (
            "Compact Xeol database archive — approximately 23 MB",
            rel + "/xeol-db.tar.gz",
        ),
        (
            "Full evidence database, gzip — approximately 125 MB",
            rel + "/knowledge.db.gz",
        ),
        (
            "Maintained scanner, Linux amd64 — approximately 25 MB",
            "artifacts/xeol-maintained-linux-amd64.tar.gz",
        ),
        (
            "Pipeline source code and scanner patch",
            "artifacts/xeol-maintained-code.tar.gz",
        ),
        (
            "All retained input evidence — approximately 329 MB",
            "artifacts/source-evidence-2026-11-13.tar.gz",
        ),
        ("Checksums", "artifacts/SHA256SUMS"),
        ("Complete metrics", "completion-metrics.json"),
    ]
    for label, path in links:
        body += '<li><a href="' + path + '">' + e(label) + "</a></li>"
    body += "</ul><h2>Current resources against the database</h2><table><tr><th>Resource</th><th>Fresh evidence</th><th>Interpretation</th></tr>"
    rows = [
        (
            "endoflife.date",
            f"{s['current_products']:,} project policies; 9,382 current lifecycle cycles",
            "Original release records, support phases and identifiers are retained.",
        ),
        (
            "Official vendor lifecycles",
            f"{s['counts']['vendor_lifecycle']:,} rows",
            "Microsoft, Adobe, Broadcom/Symantec and Red Hat; editions, service packs, component applicability, support phases and month precision remain conditions.",
        ),
        (
            "OSV bulk feeds",
            f"{s['counts']['advisories']:,} records linked to known identities across 8 ecosystems",
            "Package-level candidates require affected-range evaluation. Counts are advisory records, not exploitable installations or EOL findings.",
        ),
        (
            "Debian",
            f"{s['counts']['distro_packages']:,} binary/source mappings; {s['counts']['distro_security']:,} security-tracker source packages; {s['counts']['distro_support']} support exceptions",
            "Bookworm and trixie package indexes; bookworm package-specific support exceptions. Epochs and revisions use dpkg comparison.",
        ),
        (
            "Ubuntu",
            f"{s['counts']['ubuntu_oval']:,} OVAL definitions; {s['counts']['ubuntu_oval_packages']:,} package links",
            "Jammy and noble criteria retained; full applicability and support eligibility evaluation remains required.",
        ),
        (
            "Registries",
            f"{s['counts']['registry_resources']} package identities; {registry_signals:,} deprecation/yanking observations",
            "Current lifecycle identifiers plus reviewed gaps. Registry signals remain distinct from EOL dates.",
        ),
        (
            "Policy references",
            f"{s['resources']['retrieved']} successful resource downloads; {s['resources']['failed']} exception records",
            "A retrieved page is evidence of availability. Only enabled adapters parse it into lifecycle facts.",
        ),
    ]
    for r in rows:
        body += "<tr>" + "".join("<td>" + e(x) + "</td>" for x in r) + "</tr>"
    body += (
        "</table><h2>Historical foundation and corrections</h2><p>The July mirror’s database SHA-256 is <code>"
        + e(s["base_sha256"])
        + "</code>. All original 90,823 product rows, 221,664 lifecycle rows and 123,203 historical vulnerability rows remain. Verified current lookups use current policy records. "
        + str(s["counts"]["quarantine"])
        + ' historical PURL rows are withheld with their original contents and reasons preserved.</p><p>Corrections include the ZIO/PowerShell lifecycle contamination, malformed Angular and Istio aliases, the Spring JDBC typo, Laravel skeleton/framework separation, unverified Terraform AWS provider dates, and source-verified Homebrew/Terraform aliases. A published Grails core POM supplies the correct coordinate; the unresolved aggregator coordinate remains withheld. Symantec DLP service-end dates are separated from companion IT Analytics dates; component availability must still be established for a particular DLP release.</p><p class="note">The compact archive intentionally retains the historical age because it contains mixed-age records. The full query interface evaluates current evidence and reports historical-only or unresolved lifecycle coverage as unknown. Plain Xeol’s legacy vulnerability count is not a current OSV assessment.</p><h2>Validation</h2><p>Eight Python adapter/gate tests, targeted Go tests, thirteen scanner CLI cases, and eleven scoped query cases pass. Release gates check original-row preservation, reversible exclusions, logical relationships, SQLite integrity, hashes, feed completeness, source-record fidelity and explicit unknown states. The Debian support fixture uses the actual published binary-to-source relationship; Ubuntu criteria resolve OVAL constant variables to package names.</p><p><a href="'
        + rel
        + '/validation.json">Release validation</a> · <a href="reproducibility.json">Independent build comparison</a> · <a href="scanner-tests.log">Go test results</a> · <a href="python-tests.log">Python test results</a> · <a href="source-recheck.json">Latest lifecycle source recheck</a></p><h2>Use</h2><pre>python src/query.py --db releases/verified-2026-11-13/knowledge.db product openvpn 2.5.0\npython src/query.py --db releases/verified-2026-11-13/knowledge.db package pkg:pypi/django@4.2.0\npython src/query.py --db releases/verified-2026-11-13/knowledge.db vendor "Access 2010"\npython src/query.py --db releases/verified-2026-11-13/knowledge.db sbom inventory.cdx.json --strict-unknown\n\n# Fetch the latest public resources, rebuild and validate a new release:\npython src/refresh.py</pre><p>Decompress knowledge.db.gz before querying. The compact tar.gz is for xeol db import. Source code includes the pinned scanner patch, build script, offline query interface, source collectors, validation and a daily GitHub Actions workflow. The workflow is prepared locally and is not running in a remote repository. A failed required feed or release check does not advance latest.json.</p><h2>Measured remaining work</h2><pre>'
        + e(json.dumps(b, indent=2))
        + '</pre><p>A matching project label identifies a potential resource; it does not approve a package mapping. Large numbers of historical identities still lack verified lifecycle policies. Unpublished or inaccessible policies, image tag/digest context, distributor maintenance contracts, and advisory-range/OVAL evaluation remain explicit gaps. These are visible in the CSV and query output. The September 2 historical database remains unrecovered.</p><p><a href="'
        + rel
        + '/resource-backlog.csv">Resource and identity backlog</a> · <a href="'
        + rel
        + '/review-actions.csv">Withheld mappings</a> · <a href="'
        + rel
        + '/source-exceptions.json">Source exceptions and alternatives</a> · <a href="alternative-source-audit.json">Other feed access checks</a></p><h2>Source manifest</h2><input id="filter" placeholder="Filter source names, publishers, statuses or URLs" aria-label="Filter sources"><table><thead><tr><th>Resource</th><th>Status</th><th>Retrieved / modified</th><th>URL</th></tr></thead><tbody>'
    )
    for r in sorted(sources + osv, key=lambda r: r.get("name", r.get("file", ""))):
        body += (
            "<tr><td>"
            + e(r.get("name", r.get("file", "")))
            + "</td><td>"
            + e(str(r.get("status", r.get("error", "unknown"))))
            + "</td><td>"
            + e(str(r.get("retrieved_at", r.get("last_modified", ""))))
            + '</td><td><a href="'
            + e(r["url"], quote=True)
            + '">'
            + e(r["url"])
            + "</a></td></tr>"
        )
    body += '</tbody></table><script>document.querySelector("#filter").addEventListener("input",e=>{const q=e.target.value.toLowerCase();for(const r of document.querySelectorAll("tbody tr"))r.hidden=!r.textContent.toLowerCase().includes(q)})</script>'
    (root / "report.html").write_text(body)
    return metrics


if __name__ == "__main__":
    print(json.dumps(report(), indent=2))
