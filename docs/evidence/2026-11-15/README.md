# Evaluated release evidence: November 15, 2026

Current data release: `releases/maintained-2026-11-15`. Its builder and archived restore code are commit **8112df7**. A subsequent reader update, **bced9d6**, adds optional offline Git ancestry without changing the database format. The current contributor archive includes that reader; the release evidence archive preserves the exact builder needed for reconstruction.

The [final source recheck](lifecycle-recheck.json) returned generation **2026-11-14T22:22:52+00:00**, matching the bundled 489-policy dataset. Raw collection retained **591 successful resources in 605 requests**, with all **14 original failures/fallbacks** and five scoped publisher alternatives visible. The September database remains unrecovered.

## Implemented and verified

| Area | Measured result |
| --- | --- |
| Native advisory orderings and limits | On the November 14 comparison inputs, evaluable ranges rise from **11,051 to 39,895 of 41,270 (96.7%)** without extra repository context |
| Fresh advisory payloads | [Current coverage](range-coverage.json): **39,896 of 41,271** ranges evaluable without repository context; Git/unorderable cases remain explicit |
| Git reader | Five local-graph tests cover divergence, fixed/last-affected/limit ancestry, source binding, missing objects and shallow/grafted graphs; no tags guessed or repositories fetched |
| Ubuntu OVAL | Both graphs retain **25,392 tests/objects/states/variables**, with zero missing references or unsupported node kinds |
| Full host checks | **40,542 Jammy** and **37,086 Noble** vulnerability definitions evaluated in controlled example hosts |
| Vendor phases | Edition/release declaration, active entitlement, servicing-release ceilings, conflicting records and date precision checked |
| Debian provenance | Exact binary version/architecture and explicit source version required before transferring support/CVE results; binNMU source versions retained |
| Go assessment | Explicit supported/EOL/unknown states and separate policy/error exits, compared with Python on 13 diagnostic packages |

Range counts measure evaluation capability, not vulnerable installed packages. Host tests use controlled declared inventories, not this machine's inventory. [Jammy](jammy-host-checks.json) retains **20,183 unknowns** for a partial inventory; declaring that controlled inventory complete resolves them while preserving its affected count. [Noble](noble-host-checks.json) also completes without unknown conditions when its required facts are supplied. Missing real-world context remains unknown.

The [vendor regression](vendor-selection-regression.json) records an error caught by the first release gate: a single published edition had been treated as the installed edition. The corrected evaluator requires explicit selection even with one row. The unpromoted candidate and compressed evidence remain separate; the final release was rebuilt from the corrected commit.

## Checks and reproducibility

- **59 current-reader unit tests**, 1,010 Maven/NuGet comparison vectors, 76 parser documentation examples and 85 Packagist reference comparisons pass.
- Full Go suite: **28 test-bearing packages**, including eight pinned image fixtures. [Recorded checks](checks.json) distinguish the 54-test builder revision from the later reader revision.
- [Data/scanner validation](validation.json): **28 checks and 18 scoped queries passed**.
- [Latest reader compatibility](reader-validation.json): the same 28 checks passed against a disposable copy of the immutable release.
- [Source/binary Go audits](scanner-audits.json) report zero findings against their recorded advisory database. The unversioned ar backport remains a separately tested mitigation, not a recognized upstream fixed version.
- [Python parser audit](python-parser-audit.json) reports no known OSV advisories for the three pinned PyPI packages and binds their exact retained manifest. The Google comparator excerpt has separate source provenance.
- [Clean restoration](restoration.json) verified **134 code files and 601 inputs** and reproduced both databases and both compressed output hashes. Proxy-aware HTTP was blocked; OS-level network isolation was not asserted. The temporary restore was removed after verification.

Runtime tool versions are recorded in [system-tools.json](system-tools.json). Byte equality is established for the recorded Python/SQLite runtime. See [operations](../../OPERATIONS.md) and [applicability contracts](../../APPLICABILITY.md).

## Dataset and coverage

The [release summary](release-summary.json) records **20,025 current advisory records**, 23,309 package/advisory links, **4,263 vendor rows**, **135,955 Debian binary/source rows**, and **77,630 Ubuntu definitions** with 503,876 package links. The original 123,203 scanner vulnerability rows remain historical. Source exceptions are [retained individually](source-exceptions.json).

[Coverage](coverage.json) remains **201 policy products with active scanner PURLs**, **284 with simple unambiguous CPEs**, and a **356-product PURL/CPE union**, against 489 collected policy resources. This work improves interpretation and applicability; it does not invent extra artifact mappings. The [repeated July comparison](comparison.json) preserves original products/cycles/vulnerabilities and retains the six diagnostic finding changes. The [research backlog](resource-backlog-summary.json) remains explicit.

## Output identity

| Artifact | SHA-256 |
| --- | --- |
| `1/xeol.db` | `7bdb65f1c5e23ca2d5e87f396ecce57540853898ad4f1499b6fd15220aa2234b` |
| `knowledge.db` | `96b2c5ef7aade0fde27ba18511fa517bb0521697d944950d4b5de2ac33f0183c` |
| `knowledge.db.gz` | `306131a9a2eb4e67d69d10cd303a0bc12e68c4514e9f40d0cacfbcb7ab290aee` |
| `xeol-db.tar.gz` | `2ae28d24fe6c633196a2d975714373ccfbd40ffe8a1c252ad6d013085061e1c6` |
| `release-evidence.tar.gz` | `e7c7707c13be2f0612e353b7790e10391980ab28dc84f2a321c25e39cd2806a2` |

The evidence archive includes the verified July foundation, complete raw snapshot, exact builder code, scanner, matching audits and runtime context. The code-only contributor package is separate. Source-specific data redistribution terms and hosted deployment are still tracked in the [issue register](../../KNOWN_ISSUES.md); no remote publication was performed.
