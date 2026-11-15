# Known issues and remaining discrepancies

This register starts with the November 13 baseline and includes November 14–15 implementation updates. See [research progress](RESEARCH_PROGRESS.md) for current implementation details. IDs below are documentation references, not existing hosted tickets. **Open** means the limit remains; **mitigated** means unsafe inference is blocked but the underlying coverage gap remains. P1 affects interpretation or trustworthy releases; P2 is important improvement work. Numbers are dated measurements, not promises about future feeds.

| ID | State | Priority | Work |
| --- | --- | --- | --- |
| [XEOL-001](#xeol-001-september-database-unrecovered) | Open | P1 | Recover and validate the September 2 database |
| [XEOL-002](#xeol-002-catalog-size-overstates-coverage) | Open | P1 | Close missing-policy and artifact-mapping gaps |
| [XEOL-003](#xeol-003-unsafe-historical-identities-withheld) | Mitigated | P1 | Resolve 156 withheld historical PURL rows |
| [XEOL-004](#xeol-004-vendor-resources-need-contract-context) | Scoped evaluator implemented | P1 | Extend retained phase rules and contract evidence |
| [XEOL-005](#xeol-005-distributor-context-is-partial) | Applicability implemented; eligibility remains | P1 | Extend distributor/entitlement coverage |
| [XEOL-006](#xeol-006-advisory-applicability-is-incomplete) | Mitigated; work remains | P1 | Evaluate OSV ranges and replace historical scanner counts |
| [XEOL-007](#xeol-007-freshness-gates-are-not-uniform) | Mitigated; work remains | P1 | Define and enforce age by evidence type |
| [XEOL-008](#xeol-008-matching-and-cli-contracts-differ) | Mitigated; work remains | P1 | Align version semantics and explicit unknown handling |
| [XEOL-009](#xeol-009-source-exceptions-and-feed-drift) | Mitigated; work remains | P2 | Recover resources and harden collection/parsing |
| [XEOL-010](#xeol-010-runtime-and-scanner-validation-limits) | Mitigated; work remains | P2 | Modernize and broaden tested runtimes/scanner coverage |
| [XEOL-011](#xeol-011-release-operation-and-evidence-retention) | Mitigated; work remains | P1 | Establish hosted releases and preserve all rebuild inputs |
| [XEOL-012](#xeol-012-third-party-redistribution-review) | Open | P1 | Document source-by-source redistribution terms |
| [XEOL-013](#xeol-013-direct-purl-scans-crash-the-inherited-cli) | Resolved November 14 | P1 | Fix direct PURL-file scanner input |

## XEOL-001 September database unrecovered

**Evidence:** [historical-target.json](../historical-target.json) records reported build time `2026-09-02T00:00:45.462566Z` and reported database SHA-256 `7e1f630c758782f51bed57650e90893b31deed3d371c603f7786690b44ee2a00`, attributed to the earlier downloaded MetroStar/epyon CI artifact. The artifact itself is not retained in this source repository, so this is a research lead with that limitation. The actual recovered foundation is the July mirror with separately verified archive/database hashes.

**Impact:** No byte-for-byte comparison against the September database is possible. The July mirror packaging date does not prove the age of its underlying lifecycle facts. Current source overlays do not reconstruct unknown original September contents.

**Acceptance:** Recover database bytes, document where they came from, validate SQLite integrity and schema, compare the database hash to the reported fingerprint, preserve archive and database hashes separately, and publish a row/coverage delta against July. A newly built database or an archive filename alone does not close this issue.

## XEOL-002 Catalog size overstates coverage

**Evidence:** The recovered base contains 90,823 products, 84,186 PURL rows and 221,664 cycle rows, but only **81 products have both PURLs and cycles**. The current resource backlog covers 85,676 historical entries with PURLs or cycles:

| Classification | Entries |
| --- | ---: |
| Current identity bridge recorded | 947 |
| Current project source found; artifact mapping needs verification | 391 |
| Historical lifecycle source needs recovery or authoritative replacement | 494 |
| Official vendor resource linked; edition/version context required | 245 |
| No lifecycle policy established; registry/advisory evidence separate | 83,599 |

The [dated summary](evidence/2026-11-13/resource-backlog-summary.json) records these categories. Its denominator differs from raw product/PURL counts and from the older coarse `summary.backlog` categories; do not combine them. The complete generated `resource-backlog.csv` identifies the individual rows.

**Impact:** 489 current policies, 947 historical identity bridges, 1,147 bridge rows, or 4,263 vendor rows are different units. None is the number of fully verified package-version verdicts. A name-based resource hit is not a confirmed artifact mapping.

The [direct comparison](COMPARISON.md) measures 201 products with both active scanner PURLs and cycles, up from 81, and 718 distinct PURL strings linked to cycles, up from 301. The Python current identity map spans 204 policy products. Those structural measures clarify useful coverage; they do not make the remaining 489-policy catalog completely scanner-mapped.

**Acceptance:** Improve scoped coverage through evidence-backed mappings or authoritative policies, preserve unknowns where no policy exists, and report denominators plus before/after results. This issue closes only when the project's intended coverage is explicitly defined and measured, not when arbitrary row counts increase.

## XEOL-003 Unsafe historical identities withheld

**Evidence:** 156 original PURL rows are preserved reversibly in `quarantine`; reasons and counts are in the [snapshot summary](evidence/2026-11-13/summary.json).

| Rows | Reason | Evidence needed to resolve |
| ---: | --- | --- |
| 145 | Distributor aliases | Exact suite, source package, revision, architecture and applicable support policy |
| 3 | WordPress/Drupal image aliases | Image tag/digest to installed software version and image-maintainer policy |
| 3 | Malformed or ambiguous PURLs | Correct published artifact identity, keeping valid existing mappings separate |
| 1 | ZIO schema lifecycle duplicates PowerShell | Independent authoritative ZIO policy; do not reuse the copied dates |
| 1 | Misspelled Spring `jbdc` artifact | Published coordinate; correct `jdbc` mapping already exists |
| 1 | Laravel application skeleton | Resolved installed `laravel/framework` dependency/version |
| 1 | Unverified .NET linux-bionic-arm runtime | Published artifact identity and applicable channel policy |
| 1 | Terraform AWS provider mirror dates | Authoritative provider lifecycle policy, not release dates |

For ZIO `pkg:maven/dev.zio/zio-schema-json_2.13`, historical product `-531837381` has nine unique lifecycle values exactly matching PowerShell. The query returns withheld/unknown rather than transferring that policy. For `laravel/laravel`, a dependency range in a template does not establish the installed framework version; a lockfile or resolved SBOM is needed.

Other documented identity discrepancies include an Angular PURL containing a literal inline comment, an Istio image path with an extra `library` namespace, and the unresolved Grails coordinate `org.apache.grails/grails`. Valid Angular/Istio mappings remain; Grails `grails-core` is verified by a published POM and metadata, while the unverified coordinate is blocked. These cases are not all additional quarantine rows and must not be double-counted.

**Impact:** The old database could assign an unrelated lifecycle to a package or image. Withholding avoids that inference but reduces legacy match coverage.

**Acceptance:** Resolve each identity independently with positive and negative cases, retain original rows and reasons, and demonstrate the exact artifact-to-policy link. Unknown is the correct outcome if no authoritative lifecycle exists.

## XEOL-004 Vendor resources need contract context

**November 15 update:** An explicit phase evaluator now requires edition/release selection and caller-declared entitlement, preserves month precision, handles servicing-release ceilings and rejects conflicting/stale records. Microsoft, Adobe, Broadcom and Red Hat phases are covered with positive/negative tests. This is a scoped phase decision, not authentication of a support contract; see [applicability](APPLICABILITY.md).

**Evidence:** 4,263 parsed vendor rows comprise Microsoft 2,942, Broadcom 802, Adobe 375 and Red Hat 144. Broadcom includes 140 DLP component/version resource rows. Vendor payloads and timestamps are retained in `vendor_lifecycle`; a resource or name bridge is not an automated support contract decision.

**Impact:** Microsoft mainstream, extended, retirement and service-pack dates differ. Adobe core/extended support differs. Red Hat statements may have month precision and subscription conditions. DLP parent releases, component availability, and companion ITA products have distinct dates. Flattening these into a package EOL date produces incorrect results.

**Acceptance:** Implement phase/edition/entitlement-aware rules with explicit required input and unknown results when context is missing. Preserve date precision, cite original records, and add contradictory-parent/component examples. Until then use `vendor` queries as evidence lookup.

## XEOL-005 Distributor context is partial

**November 15 update:** Jammy/Noble OVAL now retains and evaluates the complete test graph with three-valued boolean/negation/extension, dpkg EVR, host family/codename, uname and computed kernel variables. Full-host evaluation includes kernel definitions without package links. Missing context remains unknown; Ubuntu support/ESM eligibility remains separate. Debian now retains source versions and architecture and requires an exact indexed binary relationship or explicit source coordinate. Unindexed binaries do not inherit current source support/CVE verdicts.

**Evidence:** Debian binary-to-source indexes cover bookworm/trixie **amd64 main and security**, with 135,900 rows. The 48 support exception records are bookworm policy; absence from that list is not proof of support. Jammy/Noble OVAL contains 76,859 definitions and 487,555 package links, with retained criteria but no complete evaluator.

**Impact:** Debian epochs and revisions matter; the query uses `dpkg` comparison for relevant checks. Other architectures/components, complete trixie exception policy, RHEL/Fedora and other distro adapters remain gaps. Ubuntu candidates do not establish CVE applicability or support eligibility. `--scope upstream` cannot answer a downstream support question.

**Acceptance:** Define supported suites, architectures, repositories and entitlements; implement binary/source and full applicability rules with backport, epoch/revision, ESM/subscription and missing-context cases. Report coverage and retrieval dates per suite. A retrieved XML document alone is insufficient.

## XEOL-006 Advisory applicability is incomplete

**November 15 update:** Native PyPI, Maven, NuGet, RubyGems and Packagist ordering, semantic ecosystem ordering and finite limits are implemented. Evaluation coverage on retained November 14 payloads rises from 11,051 declared SEMVER ranges to 39,895 evaluable ranges out of 41,270 without additional repository context. The latest reader also evaluates Git ancestry with an explicitly bound local repository/full installed commit; missing graph evidence and invalid/unrecognized forms remain unknown. Legacy counts are labeled historical; Go assessment reports no legacy count.

**November 14 update:** Explicit versions and declared OSV SEMVER ranges now have source-age-aware applicability checks. Fixed/last-affected boundaries, multiple intervals, prerelease precedence, build metadata and withdrawal have regression tests. ECOSYSTEM/GIT ordering and finite limit constraints remain unassessed; legacy scanner vulnerability counts remain historical.

**Evidence:** Eight bulk feeds produce 19,988 catalog-linked advisory records and 23,271 package/advisory links. Raw affected ranges are retained; the query excludes withdrawn advisories and can identify explicitly listed affected versions. It does not implement complete ecosystem-specific range semantics. The original 123,203 `vulns` rows remain unchanged.

**Impact:** A package-level candidate is not a confirmed affected installed version, exploitability statement, or EOL fact. The scanner's legacy vulnerability count is historical even when the separate OSV snapshot is current.

**Acceptance:** Add ecosystem-specific range evaluation with introduced/fixed/last-affected boundaries, prerelease, aliases, withdrawal and version-format cases. Return candidate/unassessed when semantics cannot be evaluated. Either connect the scanner to that evaluated evidence or clearly replace its historical count behavior.

## XEOL-007 Freshness gates are not uniform

**November 15 update:** Go `assess` applies the same five-day/current-source policy as Python, including future and missing dates. The legacy scanner global metadata remains conservatively historical. Frozen clocks now drive Python verdict dates as well as source age.

**November 14 update:** All Python evidence families now use a shared five-day freshness policy. Stale/missing/future lifecycle and advisory evidence cannot produce current verdicts; vendor/registry evidence carries explicit usability metadata, and stale distributor evidence cannot establish support. The old evidence paragraph below describes the baseline. Global mixed-age Go metadata and the difference between lookup evidence and a contract verdict still need care.

**Evidence:** Python package/product lifecycle queries enforce a five-day source age limit. Vendor, registry and distributor paths expose timestamps but do not all apply the same limit. Global scanner metadata intentionally keeps historical age. The November 13 source recheck was byte-identical to the built lifecycle API snapshot; it was not a recheck of every feed.

**Impact:** A successful build or a recent code version does not make every row fresh. Disabling the scanner age check is an explicit mixed-age research choice, not a freshness fix. A dated test can pass then return unknown after five days.

**Acceptance:** Define an age policy for each evidence family, include publication/retrieval semantics, apply it consistently across query paths, and test expired/future/missing timestamps. Retain conservative scanner metadata until per-record age can be represented truthfully.

## XEOL-008 Matching and CLI contracts differ

**November 15 update:** Go `assess` now returns EOL/supported/unknown for current PURL evidence, with EOL exit 1, strict unknown exit 2 and execution/input exit 3. Python uses the same policy/error codes. The shared sixteen-cycle contract and a release-level Go/Python status matrix protect this interface; the legacy finding-only scanner and CPE/provider scope remain distinct.

**November 14 update:** Go/Python lifecycle selection now shares sixteen contract cases and conservative exact/numeric-prefix semantics; implicit prerelease and distro-revision matches are rejected. All Python query commands accept EOL/unknown policy exit flags. The Go report still conflates supported/unmapped/unknown no-findings, so complete reporting equivalence remains open. The paragraph below describes the original baseline.

**Evidence:** Python chooses exact labels or conservative numeric-prefix cycles and rejects many prereleases. Go SemVer matching accepts a broader set and normalizes some Ruby/four-component versions. Python SBOM `--strict-unknown` exits 2 for unknowns; ordinary package/vendor/product commands exit 0 on successful execution even for EOL/unknown. Go has an EOL failure flag, but no-finding output conflates several states.

**Impact:** The same package/version can produce different matching coverage in the two interfaces. Treating exit 0 or an empty scanner report as “supported” is incorrect. No complete all-ecosystem equivalence suite exists.

**Acceptance:** Define a shared behavior matrix by ecosystem/version/scope, retain differential fixtures, and implement or explicitly document each remaining divergence. Add an explicit policy interface for unknown/EOL failure modes without conflating execution errors with policy outcomes.

## XEOL-009 Source exceptions and feed drift

**November 14 update:** Collection now retries transient failures with shared host cooldown and bounded Retry-After handling. The new collection has 586 successes and 14 errors/fallbacks, versus 584/18 at baseline. Unreachable policies, unsupported image context, layout drift and large metadata remain research work.

**Evidence:** The [source exception file](evidence/2026-11-13/source-exceptions.json) records 18 failures/fallbacks: unreachable policy/image endpoints, superseded Debian/Red Hat paths, an invalid Grails coordinate, and npm next/renovate documents exceeding the bound with latest-only fallback. Earlier alternate Xeol/endoflife.ai endpoints also returned 403 in this environment; those failures do not establish that every other environment will fail.

**Impact:** Optional evidence can be partial. HTML layout or feed/schema changes can break parsing or dated count expectations. Bounded retry and `Retry-After` behavior is now implemented. Five failed policy URLs have scoped publisher alternatives in the extended November 14 snapshot; the original failures remain visible. Validation includes dated integration expectations and row minima that must be reviewed as sources evolve.

**Acceptance:** Replace failed resources with authoritative equivalents where possible, preserve both original failure and resolution, implement tested retry/rate behavior, and review feed-layout drift without bypassing validation. Unresolved endpoints must remain explicit rather than converted to invented facts.

## XEOL-010 Runtime and scanner validation limits

**November 15 update:** The new Go assessment package and CLI pass focused/full tests and source/binary audits; 59 Python unit tests cover the new evaluators. Upstream parser comparison vectors, doctests, copied-source hashes and a pinned-package OSV audit are retained. Current release gates additionally check OVAL graph closure and Go/Python explicit states.

**November 14 update:** Scanner builds verify the entire expected source tree as well as HEAD, use SHA-verified Go 1.27.4 and modernized dependencies including Syft 1.57.1, and pass the full Go suite with eight image fixtures. Source/binary govulncheck audits report zero findings; the local ar backport needs separate review and is not recognized as an upstream fixed version. See [security evidence and limits](SCANNER_SECURITY.md). There are now 29 Python tests, fourteen scoped queries, thirteen SBOM cases plus thirteen corresponding PURL cases and policy/error/upload checks. Validation reports status/level and full refresh requires a scanner unless --data-only is selected. The paragraph below describes baseline limitations.

**Evidence:** The maintained scanner pins v0.10.8 and was tested with Go 1.22.12. Only targeted upstream Go packages and 13 CLI cases were run; the full upstream test suite and a dependency/security audit were not completed. Python has eight focused tests and 11 data-dependent query cases. If no scanner binary exists, validation can pass without a `scanner_cases` check; that skip is not currently an explicit field. An existing scanner checkout's HEAD is not separately pinned by the build script.

**Impact:** A green data-only report is not full scanner validation. Reusing a divergent checkout or modern runtime may have untested behavior. Code version `0.10.8-maintained.20261113` is not database age. Minimum row counts detect some regressions, not completeness.

**Acceptance:** Enforce/review the source pin for reused checkouts, report skipped gates explicitly, broaden meaningful integration tests and supported runtime coverage, and modernize dependencies/toolchain with documented compatibility. Do not represent these steps as already audited.

## XEOL-011 Release operation and evidence retention

**November 15 update:** Matching Python parser audit receipts are now retained with complete release evidence, and the refresh workflow requires that audit. Source-only checks remain independent of network/data downloads. Hosted destination and permanent storage remain unconfigured.

**November 14 update:** Full refresh now creates a checksummed restoration archive containing the verified base, complete raw sources, exact code, code/input hashes, runtime/build context, optional scanner and matching audit reports. The new restore command verifies inputs and compares both databases and compressed outputs; [the hardened release restoration](evidence/2026-11-14/restoration.json) reproduced all four hashes after verifying 76 code files and 600 inputs. The workflow retains the evidence archive, CSVs and diagnostics, and requires scanner dependency audits. Hosted deployment, permanent storage and cross-runtime reproducibility remain open. Earlier baseline retention limits below describe the prior workflow.

**Evidence:** The local full snapshot was byte-reproducible in two runs using the same Python/SQLite runtime and input bytes. Cross-runtime equality is unproven. The refresh workflow currently uploads compressed databases, summaries, manifests and validation, **but not the raw source snapshot, base archive, complete backlog CSVs or scanner binary**. Hashes alone cannot restore mutable remote inputs. The prepared schedule is not an established hosted service; no remote repository or public release publisher is configured.

**Impact:** A future CI artifact alone may be insufficient to rebuild its release. GitHub artifact retention is 90 days, not permanent archival. Builds with custom `--out` outside the root can fail late when forming `latest.json`; use an output inside the root. A binary-only installation lacks the upstream fixture needed for CLI validation.

**Acceptance:** Preserve exact code revision, compiler/runtime identity, verified base, complete raw source evidence, manifests, diagnostics and checksummed outputs under a documented retention policy. Test restoring a release on a clean machine. Then configure and verify the actual hosted schedule, promotion/download process and any publisher authentication. Until then follow manual [operations](OPERATIONS.md) and [sharing](SHARING.md) instructions.

## XEOL-012 Third-party redistribution review

**Evidence:** Repository code is Apache-2.0 with upstream scanner attribution. Source feeds, the historical database, vendor documents and registry metadata retain their own publishers' terms. A complete per-source redistribution/license inventory has not been produced.

**Impact:** Sharing the code license does not grant the same license to a bundled third-party dataset. Publicly accessible bytes and SHA-256 checksums do not settle redistribution terms or authenticate a publisher.

**Acceptance:** Record license/terms URL, version/date, attribution and redistribution constraints per input family, resolve uncertain historical database terms, and distinguish a code release from a data/evidence release. Include appropriate attribution in distributed artifacts. Checksum files remain useful for integrity but are not signatures.

## XEOL-013 Direct PURL scans crash the inherited CLI

**Resolved November 14:** The maintained CLI guards package-only context, rejects API upload before network access, and passes local PURL scans, EOL/no-finding exit checks, empty/invalid input checks and upload rejection tests. The following reproduction describes the old November 13 binary; it now succeeds with the maintained November 14 build.

**Evidence:** Testing the contributor setup commands against the maintained binary reproduced a nil-pointer panic in upstream `cmd/xeol/cli/commands/root.go:192`. `pkg.Provide` returns packages with a nil SBOM for PURL input, and the CLI unconditionally reads `s.Source.Metadata`. Reproduce after the [documented import/environment setup](GETTING_STARTED.md#build-and-use-the-patched-scanner):

```bash
bin/xeol purl:examples/packages.purl -o json -l 0d
```

**Impact:** Direct PURL-file input fails before reporting, although database import succeeds. The existing 13 scanner validation cases use `sbom:` input and did not cover this provider path. The [Syft JSON example](../examples/inventory.syft.json) and Python query are working alternatives. This is a CLI/provider bug, not evidence that the database import failed.

**Acceptance:** Handle package-only context without dereferencing an absent SBOM; define behavior for local output and any API/upload mode requiring a real SBOM. Add an end-to-end PURL input regression, including error and policy-exit cases, and keep the existing SBOM cases passing. Do not synthesize support metadata or silently enable remote uploads as a workaround.

## Suggested contribution order

First make releases restorable, clearly report which validation gates ran (`XEOL-010`/`011`), and fix the direct-input crash (`013`). Then close the highest-impact identity and policy gaps from the backlog (`002`/`003`), followed by distributor/vendor applicability and advisory ranges (`004`–`006`). Pursue historical recovery (`001`) independently; the current public-source pipeline should not depend on recovering those missing bytes.
