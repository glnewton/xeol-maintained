# Prebuilt Xeol database

Use the validated December 4, 2026 database with stock Xeol v0.10.8. From the repository root:

```bash
(cd database && sha256sum -c SHA256SUMS)
xeol db import ./database/xeol-db.tar.gz
xeol db status
```

| File | Purpose |
| --- | --- |
| [xeol.db](xeol.db) | Ready-to-use SQLite database with the original Xeol v1 schema |
| [metadata.json](metadata.json) | Schema version, timestamp and extracted database checksum |
| [xeol-db.tar.gz](xeol-db.tar.gz) | Stock Xeol import archive containing both files |
| [products-full.json](inputs/products-full.json) | Exact endoflife.date v1 API response used by the builder |
| [package-evidence.db](package-evidence.db) | Queryable deps.dev version records and OpenSSF Scorecard repository reports |
| [Package evidence inputs](inputs/package-evidence-inputs.tar.gz) | Exact raw responses and manifest for an offline rebuild of `package-evidence.db` |
| [Package evidence request manifest](inputs/package-evidence-sources.json) | URLs, retrieval times, response hashes and failures, including case-sensitive retries |
| [SHA256SUMS](SHA256SUMS) | SHA-256 checksums of the files above |

The [December 4 build record](../docs/sources/2026-12-04-r2/README.md) links the pinned historical input, full list of source requests, ETL code and validation results. The [data terms](../docs/DATA_TERMS.md) and [notices](../NOTICE.txt) record attribution.

Use the package evidence guide to query a package or repository immediately or replay the published transformation. [Queries and rebuild commands](../docs/PACKAGE_EVIDENCE.md)

The mapping evidence SQLite database and its factual input cover AWS service calendars, Repology packages, NIST CPE records, Cisco milestones and Apple device service classifications. [Database](mapping-evidence.db) · [Exact SQLite input](inputs/mapping-evidence.json) · [Build, queries and measured scope](../docs/MAPPING_EVIDENCE.md)
