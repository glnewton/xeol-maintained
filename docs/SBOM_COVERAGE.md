# Check lifecycle coverage for an SBOM

Run the coverage command from a clone of this repository. Python and the committed `database/xeol.db` are sufficient. The command opens the database read-only and runs offline.

## One inventory or a collection

```bash
python scripts/sbom-coverage.py examples/inventory.cdx.json
python scripts/sbom-coverage.py examples/inventory.cdx.json examples/inventory.syft.json
python scripts/sbom-coverage.py ./sboms --json > coverage-report.json
```

Supply individual files or directories. Directory discovery visits JSON files recursively. Overlapping paths to the same file count once. The report gives a numerator and denominator for each SBOM and for the entire collection. A component appearing in two inventories counts twice. An empty inventory has zero observations and a null coverage percentage.

The bundled CycloneDX inventory has one covered component out of two. The Syft inventory has two out of three. Together they give **3/5 covered (60%)** with the December 4 revision 2 database. Django is covered in both inventories, Caddy is covered in the Syft inventory, and the ZIO component has no matching database identifier in either.

## What counts as covered

A covered component has an explicit Package URL or CPE that maps to one database product, a version that selects a release line, and a usable EOL date or explicit boolean statement on that line. Both active and ended release lines count. The report measures the data present in the selected database, including inherited July records. Publisher verification, freshness, distributor support and entitlement require separate evidence. The [July review](evidence/2026-12-04-july/README.md) documents the limits of the historical data.

The tool reads Syft JSON artifacts, SPDX 2.x JSON packages and CycloneDX JSON components. For CycloneDX it includes a declared subject in `metadata.component` and recurses into nested components. SPDX identifiers come from package external references. Services, SPDX files and dependency edges are outside the component denominator.

Names are display labels. Matching uses the project's PURL and CPE parsers and version-to-cycle selector. PURL qualifiers and subpaths remain part of the identity. A matching CPE can identify a product when a PURL is unmapped. Conflicting owners, conflicting versions and unsupported identifiers are visible in the results. These are structural database lookups. The stock Xeol binary has its own matching and findings behavior.

## Read the report

Text output shows each file's coverage and lists gaps by component. JSON includes every component, its SBOM reference when present, identifiers and their candidate product IDs, the matched product, and the selected cycle and EOL fields when covered. The `identity_matched` count includes occurrences mapped to one product even if the release line cannot be assessed.

| Outcome | Interpretation |
| --- | --- |
| `covered` | A unique product and release line supply lifecycle data. |
| `missing_identifier`, `invalid_identifier`, `invalid_component` | The record lacks a usable identity or has malformed fields. |
| `unmapped_identifier` | The database has no match for the supplied identifiers. |
| `ambiguous_product`, `conflicting_version` | The identifiers point to competing products or disagree on the version. |
| `no_lifecycle_cycles`, `missing_version`, `no_matching_cycle` | The product is known, but its release line could not be selected. |
| `missing_cycle_data`, `conflicting_cycle_data` | The selected line has no usable statement or has competing statements. |

Use `--db PATH` to select another schema-v1 Xeol database. Use `--fail-on-gaps` in CI to return exit code 1 when any component lacks coverage. By default a completed report exits 0 regardless of coverage. An unreadable file, malformed JSON, explicitly supplied unsupported input, or database error returns 2. For file errors the report still includes successfully processed inventories and records the errors separately. Directory discovery lists unrelated JSON files under `skipped_json`.
