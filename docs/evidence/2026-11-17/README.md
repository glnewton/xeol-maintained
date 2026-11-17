# November 17 validated release and gap review

Current local data release: `releases/maintained-2026-11-17-r2`. Exact archived builder: **b5e3aec**. Scanner: **0.10.8-maintained.20261117**. The contributor code additionally contains the resulting documentation and evidence. No September database or original production builder was recovered; the verified July foundation remains unchanged.

## Comparable baseline and current result

| Measure | Original July | November 15 r2 | Current |
| --- | ---: | ---: | ---: |
| Products with PURLs and lifecycle cycles | 81 | 211 | **222** |
| Distinct PURL strings linked to cycles | 301 | 731 | **750** |
| Current policy catalog | — | 489 | **489** |
| PURL/CPE identity union in that catalog | — | 368 | **380** |
| Policies with at least one source-reported latest version routed to its cycle | — | 336 | **348** |

The last row is a routing probe, not verification of installed artifacts or every release. The prior routing probe uses the prior four-component selector on the November 15 snapshot; it is separately [retained](baseline-instrumented-coverage.json). Identity coverage is **380/489 (77.7%)**. **Eight identity-mapped policies still need version/context rules**, and 24 have no latest-version example in the source feed. These are different limitations and must not be counted as proven installed-package support.

The [fixed-cohort comparison](coverage-delta.json) holds all **489 policy slugs** constant: **12 identity gains**, no losses and no added/removed policies. Seven gains come from reviewed source mappings; five come from newly supplied upstream identifiers. **Eleven gains have matching reported version routes. NVIDIA's new identifier still needs platform/driver-branch context** and its numeric-version query remains unknown. Eclipse Temurin was already identity-mapped; five-part numeric versions and numeric build suffixes now select its correct cycle.

## What changed

- Verified GitHub source coordinates for Bitcoin Core, Meilisearch, Notepad++, Weakforced, Chef Supermarket, Chef Workstation and dbt. Repository identity, exact tag, annotated tag object and structured curator binding must agree. Source PURLs do not establish container, client-package or paid-support identity.
- Upstream adds identifiers for Elixir, GeoServer, Nix, Rocket.Chat and NVIDIA, plus additional identifiers for existing policies. The [scope goals](../../COVERAGE_GOALS.md) separate these upstream changes from local work.
- GitHub names are normalized according to the retained type definition while Go paths and tag/qualifier/subpath case are preserved. Prior mixed-case spellings remain readable; conflicting owners remain unknown. Five research-coordinate bridges affected by canonicalization were repaired. [All prior legacy-policy relationships remain](bridge-preservation.json).
- The dbt repository-name question is resolved by identical repository IDs. The source tag/README identify the Rust rewrite and the Python v1 branch. Public PyPI still has the 1.x publication line; no new PyPI mapping was inferred. [Evidence](dbt-lineage.json).
- Ionic's previously inaccessible policy page now returns 200; its successful live retrieval is [recorded separately](source-recovery.json). This does not create a new parsed policy adapter or change source precedence.
- Restore comparison accepts compressed-only reference releases and hashes decoded database bytes. The actual clean restore below used that path.

The current structural PURL categories are **113 package-manager policies**, **82 container policies** and **157 source-repository policies**; they overlap. The [complete per-policy inventory](policy-coverage.json) includes source-reported version probes and unresolved examples.

## Tests and restoration

**83 Python tests**, **30 release gates** and **52 scoped query cases** pass. The shared Go/Python selector contract has **22 cases**. Go assessment agrees with Python on **26 reviewed artifact/version inputs**. The legacy scanner additionally passes **14 real published source-tag cases**, gaining seven justified EOL findings relative to July; this is a scoped diagnostic, not an independent accuracy benchmark. The original 13-case comparison still has six finding differences.

Current Go package/CLI tests and source/binary audits pass; pinned Python parser audits report no known findings. The earlier full suite/image fixtures remain separately dated evidence, not newly rerun coverage. The local ar backport limitation and advisory-database dates remain relevant.

[Clean restoration](restoration.json) verified **182 code files** and **673 inputs**, then reproduced both database files and both compressed outputs **byte-for-byte**. Reference databases were supplied only in compressed form. Proxy-aware HTTP was blocked; OS-level network isolation was not asserted. The temporary restored tree was removed after its proof and host checks were retained. The original decoded databases were reconstituted and hash-verified for local use.

Both current Canonical feeds were evaluated with controlled complete inventories: Jammy **40,762** and Noble **37,331** vulnerability definitions, with no unknown conditions. These are declared test scenarios, not this machine's inventory or evidence of support eligibility. [Contexts and results](host-checks.json).

The [July comparison](comparison.json) retains every original product/cycle/vulnerability row and all original PURL strings, including 156 reversible quarantine rows. Historical vulnerability rows remain **123,203**, while the current imported advisories are **20,084** with **23,371** links. OVAL now contains **78,095** definitions; Debian indexes contain **136,046** binary/source rows and 80 support rules.

## Remaining work, explicitly classified

[The work queue](mapping-workqueue.json) lists **109 policies without artifact mappings**:

- **42** software artifact/distribution reviews.
- **25** managed-service/deployment contexts.
- **20** device/model contexts.
- **20** OS distribution/edition/build contexts.
- **2** standards needing an implementation product rather than an invented package identity.

The eight additional identity-mapped policies with no matching latest-version example are listed separately, with raw version/cycle examples. Passing one routing probe does not validate all other versions of that policy.

[Next investigation receipts](next-investigations.json) record why Apache Subversion's mirror, CockroachDB's exact latest tag and SonarQube Community/Server versions were not equated without further evidence. The historical backlog still has **83,593 entries without established lifecycle policy**; that is separate from the 489-policy catalog.

The [final live source check](lifecycle-recheck.json) matches the bundled API bytes. The lifecycle source generation is **2026-11-17T03:28:48+00:00**. Collection retained **663 successes in 676 resources**, with all **13 failures/fallbacks** visible. Each other feed retains its own timestamps. Source-specific redistribution, entitlement, hosted scheduling and September recovery remain in [the issue register](../../KNOWN_ISSUES.md). No public deployment or publisher contact occurred.

## Artifact identity

| Artifact | SHA-256 |
| --- | --- |
| `knowledge.db` | `08b2ab34f56792b4562a22fba968b8185bea105abeca3dd72dd6d1606ad2dac3` |
| `1/xeol.db` | `9fc4c17384fbf4d3ce6769b2c36111d0f4a6011a5b70c6844cca145c1c57412e` |
| `knowledge.db.gz` | `b29d059dfd20c45832be701873544d82490561c179adeb4ae0a444758d6a4384` |
| `xeol-db.tar.gz` | `d670d8401051c17bb5431006e60519e73d9e7f70c325b0078821c9b558df124e` |
| `release-evidence.tar.gz` | `ff3740fede4521a925e80a926c6789e3fcd4d99c6bdc15aeb6118ca3c3afba26` |

[Current range measurements](range-coverage.json) and [individual unassessed non-Git records](range-discrepancies.json) retain the remaining advisory ordering work.
