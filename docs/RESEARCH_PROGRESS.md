# Research and robustness progress: November 14, 2026

The latest [November 15 r2 results](evidence/2026-11-15-r2/README.md) add verified artifact mappings, literal CPEs and Debian 13 support rules. The remaining text is the earlier dated research record.

This is the dated November 14 record. The [November 15 results](evidence/2026-11-15/README.md) add native/Git ordering, vendor phases, host OVAL and explicit Go policy assessment.

This update fixes the direct-PURL crash and adds safeguards and evidence access. Missing historical bytes, unpublished policies, vendor entitlements and uncertain redistribution rights remain explicit in the [issue register](KNOWN_ISSUES.md).

## Implemented and checked

| Area | Result | Verification |
| --- | --- | --- |
| Direct PURL scanning | Package-only scans no longer dereference a missing SBOM; upload attempts fail before network access | Go regression and CLI success, EOL-exit, no-finding, empty/invalid-input and upload-rejection checks |
| Source pin and toolchain | Reused scanner checkouts must match the pinned HEAD; current build tested with official SHA-verified Go 1.27.4 | Targeted Go packages, command tests and PURL provider tests |
| Matching | Go and Python share conservative exact-label/numeric-prefix behavior, preserving four-component versions and refusing implicit prerelease/distro-revision matches | Sixteen shared cases in `tests/fixtures/lifecycle-matching.json` |
| Policy exit codes | All Python query commands accept `--strict-unknown` and `--fail-on-eol` | Unknown exits 2, EOL exits 1; unknown takes precedence if both apply |
| CPE-only evidence | Exact simple CPEs can resolve current policies without inventing PURLs; version conflicts and constrained/ambiguous identities remain unknown | Unit/scoped queries and CPE-only SBOM handling |
| Freshness | Shared five-day policy handles stale, absent, invalid and future timestamps across lifecycle, advisory, registry, vendor and distributor query paths | Frozen-clock and stale-evidence query tests |
| Advisory applicability | Explicit versions and declared OSV SEMVER ranges can produce applicability results | Boundary, prerelease, build metadata, withdrawal and unsupported-range tests |
| Collection | Bounded transient-error retries, shared host cooldown and bounded `Retry-After` handling | Rate-limit, permanent-error, long-delay and oversize-payload tests |
| Release gates | Skipped scanner checks are explicit; full refresh requires a scanner unless `--data-only` is selected; invalid outputs fail before downloads | Validation-level/status fields and early-gate tests |
| Rebuild inputs | Full refresh retains raw sources, verified base archive, exact code, runtime context and optional scanner binary in a checksummed evidence archive | Archive determinism/permissions test and retained input/code hashes |
| Scanner dependencies | Syft 1.57.1 and current pinned dependency graph; constrained downloader and root-relative extraction; local MIT ar backport | Full Go suite including eight image fixtures, targeted race tests, zero reported source/binary audit findings; [audit limits](SCANNER_SECURITY.md) |
| Complete source pin | Reused checkouts are compared with the entire expected upstream-plus-patch tree using an isolated index | Unrelated tracked changes and unexpected Go files rejected before compiling |
| Restore command | `src/restore.py` verifies retained hashes, rejects unsafe archive entries, rebuilds without source downloads and compares four output hashes | Clean-directory restoration and archive safety regressions |

The inherited scanner's global age remains conservative. Registry signals are separate from lifecycle. Vendor rows remain evidence lookups, not a full support-contract evaluator. A Go report with no finding still cannot distinguish all supported and unknown cases.

## Measured coverage

On the retained November 13 database, active PURLs cover **201 policy products**. Exact simple and unambiguous CPE bindings cover **284**; the union covers **356**, adding **155 policy products** to Python queries/SBOM handling. These are policy-product counts, not verified installed-version verdicts; they do not increase the Go scanner's PURL count.

The raw PURL/CPE union has 358 products, but two fail conservative identity checks. The query also refuses constrained edition/update/target fields, unsupported escaped forms, missing versions and conflicting CPE/component versions. The shared Red Hat Ansible CPE demonstrates why similar names are insufficient.

## Source recheck and recovery research

The original November 14 collection retained **586 successful resources out of 600 requests**, with **14 errors/fallbacks** and 602 recorded attempts. The extended `2026-11-14-hardened` snapshot retains five additional publisher-controlled alternatives for Ionic, Joomla, WordPress, openSUSE and Kindle: **591 successes in 605 resources**, while preserving all 14 original failures. These are scoped evidence alternatives, not automatic date overrides. Atomic manifest replacement prevents an extended snapshot from changing a retained snapshot that shares files.

The lifecycle API still reports generation `2026-11-13T00:09:58+00:00` and 489 policies. A later retrieval does not reset that source generation time. Other feeds have their own retrieval timestamps. There are now 29 Python unit tests; dated November 13 measurements retain their original meaning.

The official Xeol listing still failed here; the mirror still exposes July. Queried Internet Archive availability/CDX endpoints returned no captures for the requested listing/archive pattern. That bounded negative result does not prove no backup exists elsewhere. GitHub searches did not locate September database bytes.

Inspection of the [mirror builder](https://github.com/hellonico/xeol-open-db/blob/main/main.go) and [custom YAML](https://github.com/hellonico/xeol-open-db/blob/main/custom-rules.yaml) confirms that it downloads an upstream database, rewrites build metadata and injects Terraform/provider rules. The recovered AWS provider dates match that static YAML, strengthening the reason to withhold them. This is a community repackager, not the recovered original production builder.

The inspected [upstream outage discussion](https://github.com/xeol-io/xeol/issues/607) includes HeroDevs' acknowledgement and subsequent questions; it supplies no missing database or restored public feed. No publisher or contributor was contacted automatically.

## Remaining work and blockers

- Recover actual September bytes; a checksum cannot reconstruct a database.
- Establish authoritative policies and artifact relationships for the historical backlog. Some projects publish no EOL policy; those need truthful unknown results.
- Complete vendor contract rules, distributor coverage and Ubuntu OVAL applicability.
- Add ecosystem-specific/Git advisory orderings and finite OSV `limit` constraints. Unsupported cases remain candidates.
- Continue security review beyond the completed full Go suite, known-advisory audits and finite fuzz run; replace the local ar backport when a reviewed upstream fix is available.
- Finish [source-specific redistribution review](DATA_TERMS.md), especially the historical aggregate and mixed-origin OSV inputs.
- Select a remote repository and durable storage, then verify hosted scheduled runs. No deployment has been created by local work.

Keep dated validation and restoration evidence with each release. A previous release's byte-reproducibility proof must not be reused unless the artifact hashes match.
