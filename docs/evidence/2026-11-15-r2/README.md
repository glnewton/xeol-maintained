# Verified gap closures: November 15, 2026, r2

Current local release: `releases/maintained-2026-11-15-r2`. Its exact archived builder/reader is **a1abf1e**; the contributor package additionally includes the resulting documentation and evidence. The scanner is **0.10.8-maintained.20261115.3**. The verified July foundation remains unchanged. No September database was recovered and no remote publication occurred.

## Coverage change

The preceding maintained release was `releases/maintained-2026-11-15`. Counts below compare its recorded reader/data capabilities with this release; the CPE increase comes from enabling literal escapes in the reader.

| Measure | Previous | Current |
| --- | ---: | ---: |
| Scanner PURL policy products | 201 | 211 |
| Usable unambiguous CPE policy products | 284 | 286 |
| PURL/CPE policy union | 356 | 368 |
| Distinct PURL strings linked to cycles | 718 | 731 |
| Current catalog-linked advisories | 20025 | 20054 |
| Package/advisory links | 23309 | 23338 |
| Debian support rules | 48 | 80 |
| Registry observations | 172 | 183 |
| Historical entries with verified current bridges | 947 | 952 |
| Historical entries without established policy | 83599 | 83595 |

All **489** collected policies have cycles for explicit project/version lookup. **121** still lack a verified artifact mapping. Structural coverage does not establish installed-package correctness, entitlement or support of arbitrary versions. The [complete per-policy inventory](policy-coverage.json) identifies each mapping, ambiguity and remaining project-only lookup. Release directories also contain the CSV.

## Implemented and tested

- Eleven evidence-backed coordinates connect ten policies: Thumbor, Twig, cert-manager, Dapr, Telegraf, MetalLB, Kuma v2/v3, Cloud SQL Auth Proxy, Kotlin compiler and Apache Hop core. Published registry versions, Go declarations/origins, POMs and publisher manifests must agree. Missing/hash-mismatched/migrated evidence blocks a candidate. See [the contribution workflow](../../IDENTITY_MAPPINGS.md).
- Literal escaped Erlang/Joomla CPE identities now resolve without dropping separators or interpreting wildcards. Edition/target constraints remain explicit.
- Go assessment preserves `GoogleCloudPlatform` case and both readers reject a `/vN` module paired with another major version.
- Debian 13's combined support format adds **32 rules**, including explicit supported exceptions to broad limited patterns. The current index establishes a declared source identity even without CVE records. Package-specific support remains separate from overall distribution eligibility.
- Six failed policy URLs have publisher alternatives, including Neo4j's reference guide. The guide supplies support-contract context, not a full dated lifecycle schedule. Original failures remain visible.
- Reports now bind download paths, validation and coverage to the selected release and require matching proof for all four outputs before claiming reproducibility.

The [mapping comparison](mapping-comparison.json) checks **11 published anchors** and **9 published ended releases** against the previous maintained database. All **20 distinct Go/Python states agree**. These are scoped diagnostic cases, not an independent accuracy benchmark.

## Validation and restoration

**73 Python tests**, **30 release gates** and **34 scoped query cases** pass. Relevant Go package/CLI regressions pass in the rebuilt scanner. The prior full-suite/image-fixture evidence remains [separately dated](../2026-11-15/README.md); those fixtures were not rerun for these narrow changes. The pinned parser comparison corpus remains part of the Python suite. Source/binary Go and pinned Python parser audits report no known findings against their recorded databases; the local ar backport limitation remains.

The first unpromoted identity candidate exposed Go case folding. The next exposed source identity being incorrectly tied to the existence of CVE records. Both were fixed with regressions; their compressed evidence and diagnostics remain in separate candidate directories. Neither changed `latest.json`.

[Clean restoration](restoration.json) verified **160 code files** and **636 inputs**, then reproduced both databases and both compressed artifacts **byte for byte**. Proxy-aware HTTP was blocked; OS-level network isolation was not asserted. The disposable tree was removed after its proof was retained. Equality is established for the recorded runtime.

The repeated [July comparison](comparison.json) retains every original product/cycle/vulnerability row, all original PURL strings and **156 reversible quarantine rows**. Original PURL strings changed: **0**; unpreserved original PURL IDs: **0**. Five additional historical PURL rows now point to verified current policy. The existing 13 scanner diagnostics retain six finding differences. The original 123,203 vulnerability rows remain historical.

## Current evidence and unresolved cases

The [final live recheck](lifecycle-recheck.json) matches the bundled API bytes. The lifecycle generation is **2026-11-14T22:22:52+00:00**. The extended snapshot retains **640 resources**, **626 successes**, **14 original errors/fallbacks** and six scoped publisher alternatives. Other feeds retain their individual source/retrieval times; this is not a claim that every publisher updated every fact today.

[Range capability](range-coverage.json): **39,948 of 41,323** ranges evaluate without additional repository context. **1,330 Git ranges** need explicit installed graph/commit evidence. The remaining **45 non-Git ranges** are listed [individually](range-discrepancies.json) with advisory, package, raw events and reason. These are parser/event measurements, not affected-package counts; no invalid boundary was coerced into a verdict.

The [dbt discrepancy](dbt-source-discrepancy.json) records differing product/Python package version lines and repositories; no new dbt mapping was guessed. The [historical recheck](historical-recheck.json) records the absent original CI artifact and a verified current public scan archive containing no database and reporting the upstream outage. These bounded findings do not prove no backup exists elsewhere.

The [issue register](../../KNOWN_ISSUES.md) records remaining artifact mappings, unpublished policies, unsupported distributor/entitlement scopes, source-specific redistribution questions and unconfigured hosted operation. Code-only sharing excludes third-party bulk datasets.

## Artifact identity

| Artifact | SHA-256 |
| --- | --- |
| `knowledge.db` | `2a4770f8498f9f2896921d1cef7c95dc2b1c9441d13940673d0ec247e82f17be` |
| `1/xeol.db` | `4aa969bc657464929f111f3ee875079a140dbb60f731d8e277fadaf09f7a6723` |
| `knowledge.db.gz` | `b6f681277a813dac1672043dedc2079c15ed5f0ee6e07d3679944c9cc62af347` |
| `xeol-db.tar.gz` | `453b56b707662bc5491e5b9a2ee2aee7d2d6200577e7ecac17f9ed8e3741e850` |
| `release-evidence.tar.gz` | `b625e3416f894192849378ea7c1f1ff1e27a7d9c284a66a6fce61399e4dc8a90` |

[Unit/build/install receipt](checks-and-install.json) binds the current binary/archive and project-local imported database. The [runtime package recheck](nuget-publication-recheck.json) preserves the remaining linux-bionic-arm publication failure.
