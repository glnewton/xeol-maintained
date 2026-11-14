# Hardened release evidence: November 14, 2026

The local current release is `releases/hardened-2026-11-14`. It was built from code commit **c0e770c**, the unchanged verified July foundation and retained snapshot `2026-11-14-hardened`. Subsequent documentation commits include these results; the release's own `build-context.json` and source archive identify its exact code.

The [fresh source recheck](lifecycle-recheck.json) still returned generation **2026-11-13T00:09:58+00:00** and 489 lifecycle policies. November 14 retrieval does not make every record November 14 evidence. The September 2 database remains unrecovered.

## Measured results

| Measurement | Result |
| --- | ---: |
| Current project policies | 489 |
| Retrieved resources / requests | 591 / 605 |
| Original failures/fallbacks retained | 14 |
| Failed policy pages with new publisher alternatives | 5 |
| Vendor lifecycle resource rows | 4,263 |
| Catalog-linked current advisory records | 20,024 |
| Package/advisory links | 23,308 |
| Debian binary/source index rows | 135,952 |
| Debian support exceptions | 48 |
| Ubuntu OVAL definitions / package links | 77,630 / 503,876 |
| Reversibly withheld historical PURL rows | 156 |

See the full [release summary](release-summary.json), [source exceptions and alternatives](source-exceptions.json), and [research backlog](resource-backlog-summary.json). Resource rows, artifact identities, policy products and installed-version verdicts are different denominators.

## Validation and restoration

- **29 Python unit tests** and 122 documentation links passed before adding this evidence page.
- The full Go suite passed across **27 test-bearing packages**, including **eight image fixtures**; focused race tests also passed.
- [Release validation](validation.json) passed **24 checks**, including 14 scoped queries, 13 SBOM scanner cases, their 13 PURL equivalents and error/EOL/upload behavior.
- The [source and binary security assessment](scanner-security.json) reports zero govulncheck findings against its recorded advisory database. The unversioned local ar backport is separately mitigated and tested; [security limits](../../SCANNER_SECURITY.md) apply.
- [Clean-directory restoration](restoration.json) verified **76 code files** and **600 retained inputs**, rebuilt with the retained scanner and no Git/upstream scanner checkout, and reproduced **all four database/compressed-output hashes**. Proxy-aware HTTP was blocked; this was not OS-level network isolation. The temporary restoration directory was removed after verification.

Run `python src/restore.py --help` and follow the [restore instructions](../../OPERATIONS.md#preserve-a-complete-rebuild-handoff). Byte equality is established for the recorded Python/SQLite runtime, not every platform/runtime combination.

## Comparison with July

The [repeated comparison](comparison.json) preserves every original product, cycle and vulnerability row. Original PURL strings remain active or reversibly quarantined. Active PURL lifecycle coverage rises from **81 to 201 products**, and distinct PURL strings linked to cycles rise from **301 to 718**. Exact, unambiguous CPEs expand the Python PURL/CPE policy union to **356 products**, as described in [research progress](../../RESEARCH_PROGRESS.md).

Six of the thirteen diagnostic scanner cases change: two justified findings appear and four unsafe inferences are withheld. An empty Go report does not establish support. The [detailed comparison](../../COMPARISON.md) explains the identities, date discrepancies and test limits.

## Artifact identity

| Artifact under the release directory | SHA-256 |
| --- | --- |
| `1/xeol.db` | `7db3bad4b09572bd7201decb4434c2b62ccf37517ef73cc9ff49db842275c5d2` |
| `knowledge.db` | `39cbb90daca280f2868c4f24acbeef95b9baa67d820d16fdf0839c09ec4ea41b` |
| `knowledge.db.gz` | `a288a635c65a59bf2987eb60176fbd23cd423e823dfe9b716809f52f584a61ee` |
| `xeol-db.tar.gz` | `f85fe6fe3521bdaa24ae84edf5e5e3e1c67c15bf70b05ad60390550a96cc2f8e` |
| `release-evidence.tar.gz` | `2ad1c8d1ace13927b7dcc95b4e565f2fc3283265ddccef38772adc7b5f9e3b52` |

The scanner archive is approximately **23 MiB**, the compressed knowledge database **127 MiB**, and the restoration evidence archive **359 MiB**. The evidence archive includes verified base bytes, complete raw inputs, exact code, scanner, matching audits and runtime context. These files are separate from the code-only contributor archive. Hashes establish integrity relative to this record, not publisher authenticity or redistribution rights.

## Remaining discrepancies

The [issue register](../../KNOWN_ISSUES.md) remains authoritative. Actual September bytes, policies for the historical backlog, unresolved identities, vendor entitlement rules, complete distributor/OVAL applicability, non-SEMVER advisory orderings and source-specific redistribution terms are not established by the passing checks above. There are still **83,599 historical entries with no established lifecycle policy**; that is a research classification, not proof that all of them publish EOL schedules.

No hosted repository or scheduled deployment has been configured. Code handoff archives and a Git bundle can be shared now; bulk evidence distribution has separate [terms questions](../../DATA_TERMS.md).
