# Known issues and remaining discrepancies

This is the current issue register. The [latest results](evidence/2026-11-17/README.md) distinguish completed work from evidence still missing. Older dated reports preserve their original measurements. IDs are local documentation references, not hosted tickets. **Scoped implementation** means the stated inputs and evidence types are supported; it does not mean every product, distribution or support contract is covered.

| ID | Current state | Remaining work |
| --- | --- | --- |
| [XEOL-001](#xeol-001-september-database-unrecovered) | Open | Recover actual September database bytes |
| [XEOL-002](#xeol-002-catalog-size-overstates-coverage) | Scope measured; mapping work remains | Verify identities for additional collected policies and establish policies for historical entries |
| [XEOL-003](#xeol-003-unsafe-historical-identities-withheld) | Unsafe inference blocked | Resolve each identity/context independently |
| [XEOL-004](#xeol-004-vendor-resources-need-contract-context) | Scoped implementation | Authenticate entitlement and extend publisher-specific rules |
| [XEOL-005](#xeol-005-distributor-context-is-partial) | Scoped implementation, including Debian 13 | Extend architectures, repositories, distributions and eligibility |
| [XEOL-006](#xeol-006-advisory-applicability-is-incomplete) | Native/Git evaluators implemented | Resolve malformed feed boundaries and unsupported ordering; require installed Git evidence |
| [XEOL-007](#xeol-007-freshness-gates-are-not-uniform) | Shared freshness gates implemented | Review source-specific receipt/generation semantics and operational refresh |
| [XEOL-008](#xeol-008-matching-and-cli-contracts-differ) | Explicit assessment aligned in tested scope | Extend supported identifiers/version forms with evidence |
| [XEOL-009](#xeol-009-source-exceptions-and-feed-drift) | Alternatives and failures retained | Recover remaining publisher resources and image relationships |
| [XEOL-010](#xeol-010-runtime-and-scanner-validation-limits) | Pinned build and audits implemented | Broaden runtime/security validation and replace local ar backport |
| [XEOL-011](#xeol-011-release-operation-and-evidence-retention) | Private source hosting; local release/restore implemented | Establish durable data storage and verified refresh operations |
| [XEOL-012](#xeol-012-third-party-redistribution-review) | Partial inventory | Resolve source-specific aggregate/data redistribution terms |
| [XEOL-013](#xeol-013-direct-purl-scans-crash-the-inherited-cli) | Resolved | Keep direct-input regressions passing |
| [XEOL-014](#xeol-014-dbt-product-and-python-package-lineage) | Open; new mapping withheld | Establish applicable dbt product/package cycles |

## XEOL-001 September database unrecovered

[historical-target.json](../historical-target.json) records the reported September 2 build and database fingerprint. The actual foundation is the separately hash-verified July mirror. No newly generated database reconstructs unknown original September contents.

The original MetroStar/epyon run now returns no artifacts. A current public scan artifact was downloaded and verified against its GitHub digest; it contains no Xeol database and its Xeol logs report the missing upstream database. The upstream image metadata still identifies Xeol 0.10.8 from March 2025. This bounded recheck does not prove that no backup exists elsewhere.

**Closure:** obtain bytes, preserve archive/database hashes separately, validate SQLite/schema, compare the reported fingerprint and publish the row/coverage delta against July. See [current research evidence](evidence/2026-11-15-r2/historical-recheck.json).

## XEOL-002 Catalog size overstates coverage

All **489 collected policies** have cycles available to explicit project/version queries. **222 policies** have active scanner PURLs, **291** have unambiguous literal CPE product identifiers, and the union is **380**. The remaining **109** require explicit project lookup rather than an inferred artifact identity. These are structural coverage measures, not counts of installed or supported packages. Hardware, hosted services and software libraries may need different kinds of evidence.

The current release generates `policy-coverage.json` and `policy-coverage.csv`, with one row per policy and explicit unusable/ambiguous identifiers. Source-reported latest-version probes distinguish 348 policies with a matching example, eight needing version/context rules and 24 without examples. The work queue separates 42 software artifact reviews from 67 service/device/OS/standard contexts; see [coverage goals](COVERAGE_GOALS.md). The [reviewed mapping workflow](IDENTITY_MAPPINGS.md) now retains eighteen coordinates for seventeen policies, including seven source-only repository mappings and rejects missing, mismatched or migrated publisher evidence. Erlang/Joomla escaped CPE literals add two usable policy mappings.

The historical backlog has a different denominator: **85,676 entries with PURLs or cycles**. Its generated `resource-backlog.csv` separates verified bridges, candidate project/vendor resources, unrecovered lifecycle sources and entries with no established policy. **83,593 entries still have no established lifecycle policy**; this does not prove that all publish EOL schedules or that advisory/registry data supplies one.

**Closure:** expand evidence-backed mappings and authoritative policies within the declared scope; report denominators and exact before/after results. Do not generate identities from labels or call all catalog rows lifecycle coverage.

## XEOL-003 Unsafe historical identities withheld

All **156** unsafe original PURL rows remain reversibly retained in `quarantine`:

| Rows | Disposition |
| ---: | --- |
| 145 | Distributor aliases: exact suite, source version, architecture and policy context required |
| 3 | Image aliases: tag/digest-to-software relationship and image-maintainer policy unestablished |
| 3 | Invalid/ambiguous PURLs, including Angular's inline comment, Istio's extra namespace and an empty identity |
| 1 | ZIO schema lifecycle duplicates PowerShell; independent lifecycle policy absent |
| 1 | Spring `jbdc` typo; published `jdbc` coordinate already mapped separately |
| 1 | Laravel application skeleton; installed framework dependency/version required |
| 1 | .NET linux-bionic-arm runtime publication unverified; registry recheck returns 404 |
| 1 | Terraform AWS provider dates lack authoritative lifecycle policy |

Canonical Angular/Istio/JDBC coordinates remain usable without activating their invalid historical strings. Grails core is independently verified by published POM; the aggregator's unresolved coordinate is withheld. These corrections are distinct from proving a lifecycle for ZIO or an image alias.

**Closure:** establish the exact artifact-to-policy relationship with positive and contradictory examples. Retain invalid originals for audit. Absence of an authoritative policy correctly remains unknown.

## XEOL-004 Vendor resources need contract context

Microsoft, Adobe, Broadcom and Red Hat phase rules are implemented over **4,263 retained vendor rows**. Explicit edition/release selection, phase, caller-declared entitlement, servicing-release ceilings, date precision, freshness and contradictions are evaluated. A declaration is not authenticated proof of a contract. Other publishers and contract exceptions require their own adapters.

**Closure:** retain publisher-specific terms and verify any additional applicability/entitlement evidence. Do not flatten parent/component dates or mainstream/extended support into one universal deadline. See [applicability contracts](APPLICABILITY.md).

## XEOL-005 Distributor context is partial

Debian indexes cover **bookworm/trixie main and security, amd64 plus architecture-all entries**, with **136,046 binary/source rows**. Version and architecture establish binary-to-source transfer. An explicit source coordinate can be recognized from the source index even when it has no CVE records; absence of advisories does not invalidate its identity.

Both bookworm's split files and Debian 13's combined support format are retained: **80 support rules**, including 32 trixie rules. The publisher's explicit supported exception overrides broader limited patterns. That package-specific field does not establish the distribution's overall lifecycle or eligibility. Unindexed binary versions, mismatched architectures, stale evidence and undeclared context remain unknown.

Jammy/Noble OVAL retains complete test/object/state/variable graphs and evaluates declared host inventories, kernel conditions, dpkg epochs/revisions and three-valued conditions. Missing real inventory facts remain unknown. The controlled complete-inventory tests are not an inventory of the host running this project. Ubuntu ESM/subscription eligibility is separate.

**Closure:** add authoritative rules/indexes for more architectures, components and distributions; establish eligibility and test backports, revisions and missing context. Do not extrapolate Debian/Ubuntu policy to RHEL/Fedora or unrelated suites.

## XEOL-006 Advisory applicability is incomplete

Explicit affected versions, strict OSV SEMVER, native PyPI/Maven/NuGet/RubyGems/Packagist ordering and finite limits are implemented. Git ancestry works only with a bound local complete repository and full installed commit. It does not guess tags or fetch repositories.

[Current range measurements](evidence/2026-11-17/range-coverage.json) distinguish evaluation capability from affected installed packages. [Unassessed non-Git ranges](evidence/2026-11-17/range-discrepancies.json) retain each advisory, package, boundary and reason so contributors can investigate malformed or unsupported forms. Git context requirements are measured separately.

The original **123,203 scanner vulnerability rows remain historical**. The legacy count is labeled historical; Go `assess` reports lifecycle states without presenting that count as current vulnerability evidence.

**Closure:** establish authoritative ordering/correct source boundaries for remaining cases, preserve withdrawal/alias behavior and distinguish candidates from confirmed applicability. An advisory is not EOL or exploitability evidence.

## XEOL-007 Freshness gates are not uniform

Python and Go explicit assessment apply five-day current-source gates, rejecting undated, stale and future evidence. Policy generation remains separate from retrieval time. A reviewed identity uses the older policy/evidence time. Collector retries do not rewrite the age of retained facts.

A fresh receipt alone cannot prove that a publisher's underlying facts were updated. Stock Xeol uses the export's lifecycle snapshot timestamp for database age and update ordering. Evidence consumers can inspect each record's source time and the historical foundation timestamp in `knowledge.db`.

**Closure:** review source-specific freshness semantics with recorded generation/receipt fields and verify scheduled refresh operations. Preserve unknown where publisher currency is not established.

## XEOL-008 Matching and CLI contracts differ

Python queries and Go `assess` expose supported/EOL/unknown states, separate unknown/policy/error exits and conservative version selection. Current gates compare the engines on diagnostic packages and every newly reviewed coordinate. Both reject a versioned Go module paired with another major; Go assessment now preserves case-sensitive module paths instead of normalizing `GoogleCloudPlatform` to another identity.

Legacy findings-only scans can return no finding for both unknown and supported packages. They are not an explicit support assessment. Unsupported CPE constraints, unrecognized version forms, ambiguous identities and conflicting SBOM versions remain unknown.

**Closure:** extend identifiers/version semantics only with published evidence and shared positive/negative cases; preserve the explicit unknown contract.

## XEOL-009 Source exceptions and feed drift

The current extended snapshot retains **676 resources**, **663 successful downloads** and **13 failures/fallbacks**. Five failed policy URLs have scoped publisher alternatives; Ionic's primary page has recovered. These alternatives include Neo4j's customer-support reference guide. That guide provides contract context, not a complete dated lifecycle schedule.

Remaining failures include inaccessible antiX/Oracle-build policy URLs, unresolved image endpoints, the intentionally unverified Grails coordinate and bounded oversized npm metadata. Next/Renovate latest-only metadata is available separately. A 404 or missing support page does not establish EOL. Full exceptions and source hashes remain in the release manifest and `source-exceptions.json`.

**Closure:** obtain authoritative replacements where possible, retain original failures, review parser drift and preserve each alternative's limited scope. Successful download counts alone do not establish semantic coverage.

## XEOL-010 Runtime and scanner validation limits

The scanner pins upstream `ff0412908debe70980a59dd89faf86c9d403b6c8`, the full reviewed patch tree, Syft 1.57.1 and SHA-verified Go 1.27.4. Relevant Go package/CLI tests pass for the current changes; the earlier [full-suite evidence](evidence/2026-11-15/README.md) covers 28 test-bearing packages and eight pinned image fixtures. Current Python tests, data/scanner gates and source/binary audit receipts are recorded with this release.

Known-advisory audits report no findings against their recorded databases; that is not proof of complete security. The local MIT ar backport remains separately tested and is not an upstream fixed-version release. Byte equality is established for the recorded Python/SQLite runtime, not every supported platform.

**Closure:** replace the local backport with a reviewed upstream fix, broaden appropriate runtime/security testing and keep source/binary audit bindings exact. Report skipped gates explicitly.

## XEOL-011 Release operation and evidence retention

Full refresh requires scanner validation unless `--data-only` is explicit. Failed candidates do not advance `latest.json`. The latest restoration archive includes the verified base, full raw snapshot, exact builder code, runtime identity, scanner and matching audits. Clean restore verifies all retained files and compares both database files and compressed outputs. Proxy-aware HTTP is blocked during restoration; OS-level network isolation is not asserted.

The generated report now reads current validation, coverage, downloads and release paths. It requires matching proofs for all four output files before claiming byte reproducibility. The source handoff excludes data, toolchains, caches and credentials.

Historical replay remains time-sensitive: the archived full refresh also rechecks current-source age. For an expired snapshot, the archived standalone build/package commands can reconstruct data bytes, with hashes compared independently; this does not make the old evidence current.

The source and development history are hosted privately at [glnewton/xeol-maintained](https://github.com/glnewton/xeol-maintained), with `main` as the default branch. The first push succeeded on November 18. Full data refreshes remain manual-only; bulk data/evidence releases have not been uploaded as part of source hosting.

**Closure:** establish durable data/evidence storage, a retention policy and verified authenticated refresh/promotion/download operations. The manual GitHub workflow and 90-day CI artifacts are not an active durable data service. Source hosting completes one part of this issue; it does not close the remaining operational work.

## XEOL-012 Third-party redistribution review

[DATA_TERMS.md](DATA_TERMS.md) inventories identified terms and unresolved families. Repository/scanner code is Apache-2.0; retained Python parser and ar notices are included. endoflife.date has a retained MIT notice. The historical aggregate, mixed-origin OSV feeds, vendor documents, Canonical/Debian resources and registry metadata do not inherit the code license.

**Closure:** record exact terms/version/date, attribution and distribution constraints for each input family, especially the historical aggregate. Keep code-only and data/evidence handoffs separate. Checksums provide integrity evidence, not publisher signatures or redistribution grants.

## XEOL-013 Direct PURL scans crash the inherited CLI

**Resolved November 14.** Package-only input no longer dereferences an absent SBOM. Direct scans, malformed/empty input, policy exits and rejection of package-only uploads have regression coverage. No remote API upload is needed for local assessment.

## XEOL-014 dbt product and Python package lineage

The repository-name question is resolved: both names resolve to GitHub repository ID 53548867. The retained v2 tag, manifest and README identify a Rust rewrite and direct Python v1 development to a separate branch. A verified source-repository PURL is now available. Public PyPI publication and the applicable package-distribution scope remain separate; no new `pkg:pypi/dbt-core` mapping is enabled.

**Closure:** verify public package publication and applicable cycles before enabling a package-manager mapping. The [earlier discrepancy](evidence/2026-11-15-r2/dbt-source-discrepancy.json) is historical; [current scope and goals](COVERAGE_GOALS.md) explain the newly established repository lineage.
