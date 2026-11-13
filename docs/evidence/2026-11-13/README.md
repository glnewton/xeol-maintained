# Evidence snapshot: November 13, 2026

This directory retains small summaries and manifests from the validated local release `releases/verified-2026-11-13`. It lets a source-only recipient inspect measured claims without downloading the databases. These are **dated records**, not live status or an assertion that every retained historical fact is current. Raw source bytes, databases, full backlog CSVs and complete scanner logs are supplied separately.

## Measured changes

| Measure | Recovered base | Validated release |
| --- | ---: | ---: |
| Product rows | 90,823 | 91,312 |
| Lifecycle cycle rows | 221,664 | 231,046 |
| Active PURL rows | 84,186 | 84,706 |
| CPE rows | 0 | 503 |
| Historical vulnerability rows | 123,203 | 123,203 |
| Products with both PURLs and cycles | 81 | 201 |
| Distinct PURL strings linked to cycles | 301 | 718 |
| Current-source project policies | Not established | 489 |
| Vendor lifecycle resource rows | Separate adapter absent | 4,263 |
| Current OSV advisory records linked to catalog identities | Separate adapter absent | 19,988 |
| Historical PURL rows withheld reversibly | Separate mechanism absent | 156 |

The recovered base has only **81 product IDs with both a PURL and a cycle**, despite its much larger raw catalog. This is measured in [baseline-coverage.json](baseline-coverage.json); it is not a claim that all 81 mappings are correct. All original product/cycle/vulnerability rows remain unchanged. Original PURL strings remain active or preserved in quarantine; some active relationships were updated to current policies.

Do not add policies, vendor rows, advisory records, bridge rows and registry observations into a single coverage number. The generated [resource backlog summary](resource-backlog-summary.json) classifies 85,676 historical entries, including **83,599 without an established lifecycle policy**. It uses a different denominator from total product rows and from the older coarse backlog in the main summary.

## Inputs and integrity

The actual foundation is the July mirror; the September target remains unrecovered. See [historical-target.json](../../../historical-target.json). The lifecycle API's generation time was `2026-11-13T00:09:58+00:00`, and a subsequent lifecycle-only [source recheck](source-recheck.json) matched its bytes. This does not recheck every vendor or advisory feed.

| Artifact | SHA-256 |
| --- | --- |
| Original July archive | `0d2459c42e021d90560f00ef3dfe07f6d72d17d979b944a26690ef14a45cdae1` |
| Original July database | `39d5aa84d295c9b029f4ef5ee5debabe96d7f2b726ea61cfd7461583dd7d0d6a` |
| Compact scanner database | `c7f191dc708797793222c2b5747785083bca124d81ccdc6bafeb821a523fb2f7` |
| Compact scanner archive | `340ec8445691a96ef5e83c38b0e3d24df98f3eb3df7977d6337e68f5ecf16c30` |
| Full knowledge database | `240fd94f2ea449284883486f87c883b8caa87ad3ed9a0b753f83eb4b3b058f72` |
| Full knowledge gzip | `eeda3bf6954736ccb2348a4721e9c0414f6a019f1d34abd5826c994bceb1902a` |

[artifact-hashes.json](artifact-hashes.json) also records file sizes and hashes for the raw evidence archive, scanner patch and platform-specific binary archive. These are integrity measurements, not publisher signatures or a third-party license audit.

## Validation and reproducibility

The stored [validation result](validation.json) passed all configured checks, including **11 scoped query cases** and **13 scanner cases**. The [scanner case file](scanner-cases.json) records positive and deliberately withheld/unknown examples. Eight Python unit tests and targeted Go packages also passed during the baseline work; these summary files do not claim to contain their complete original console logs or the full upstream test suite.

Two retained-input builds with different Python hash seeds produced the same four artifact hashes, recorded in [reproducibility.json](reproducibility.json). The runtime was Python 3.12.14 / SQLite 3.53.1, with Go 1.22.12 for the scanner. [runtime-context.json](runtime-context.json) records the environment during documentation. The database build did not embed its exact source Git revision or full environment lock; that limitation remains in [XEOL-011](../../KNOWN_ISSUES.md#xeol-011-release-operation-and-evidence-retention). Byte equality across different runtime versions is not established.

## Files and what they prove

| Record | Purpose |
| --- | --- |
| [summary.json](summary.json) | Base/current counts, scope, quarantine reasons, per-feed counts, output hashes |
| [completion-metrics.json](completion-metrics.json) | Convenient dated aggregate measurements; see primary summaries for scope |
| [validation.json](validation.json) | Checks and selected query outcomes at the recorded validation time |
| [scanner-cases.json](scanner-cases.json) | Thirteen expected/found scanner examples |
| [sources-manifest.json](sources-manifest.json) | Exact source URLs, hashes, timestamps, successes and failures; not the raw bytes |
| [osv-manifest.json](osv-manifest.json) | Eight retained ecosystem bulk-feed identities and hashes |
| [source-exceptions.json](source-exceptions.json) | Eighteen unavailable/superseded/partial resources and recorded resolutions |
| [resource-backlog-summary.json](resource-backlog-summary.json) | Missing policy versus mapping/context classifications |
| [alternative-source-audit.json](alternative-source-audit.json) | Failed alternate endpoint probes from this environment and time |
| [source-recheck.json](source-recheck.json) | One later lifecycle API byte comparison |
| [reproducibility.json](reproducibility.json) | Same-runtime two-build artifact hash comparison |
| [baseline-coverage.json](baseline-coverage.json) | Original row counts and count of products with both PURLs and cycles |
| [artifact-hashes.json](artifact-hashes.json) | Integrity and sizes for associated large artifacts |
| [runtime-context.json](runtime-context.json) | Environment observed when documenting the snapshot, with its limitations |
| [comparison.json](comparison.json) | Read-only row/policy comparison and same-engine scanner outcomes against July |

Remaining gaps and acceptance criteria belong in the [known-issues register](../../KNOWN_ISSUES.md). This dated directory is evidence of the baseline, not a substitute for investigating a new source change or publishing a new release.
