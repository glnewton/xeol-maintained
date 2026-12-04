# Remediation status — 2026-12-04

Status of the findings in the [December 2 review](2026-12-02-comprehensive-review.md) and the [December 4 follow-up](2026-12-04-follow-up-review.md). The suite now has 195 tests, with no ResourceWarnings, and actionlint passes on every workflow.

| Finding | Status | Change |
| --- | --- | --- |
| H1 GIT re-introduction | Fixed | `git_ranges.py` computes both the global reading and the per-introduction reading of a GIT range, and returns unknown when they disagree |
| H2 deep SBOM exits 1 | Fixed | The SBOM walk is iterative, with depth, count and size caps; any unexpected error exits 3 |
| M1 PURL spelling | Fixed in the builder | The scanner `purls` table also gets the Syft lookup spelling (`%40` scopes, literal Go slashes, publisher letter case). Qualified identities remain query-only |
| M2 cross-ecosystem links | Fixed | Legacy products link only within the ecosystem their registry permalink establishes. The CPE method uses the legacy products' CPE rows |
| M3 EOL-day semantics | Documented | Each source's own convention is kept: vendors publish the last supported day, and endoflife.date publishes the first EOL day. Both compare against the UTC date |
| M4, M5, M6 SBOM handling | Fixed | Format markers select the inventory; an empty SBOM exits 3; field errors stay with their component; Maven `type=jar` is normalised at lookup |
| M7 restore trust | Fixed | `--pointer` or `--expected-evidence-sha256` is required (or `--insecure-unverified`, which is recorded); unlisted files are rejected; the rebuild child runs isolated |
| M8 HTTPS downgrade | Fixed | Only HTTPS redirects are followed; remote policy URLs must resolve to public addresses |
| M9 action pins | Fixed | All actions are pinned to commit SHAs and kept current by Dependabot; credentials are not persisted |
| M10 / N1 GitHub rate limit | Fixed | The read-only workflow token is sent to `api.github.com` only; rate-limit responses are retried |
| M11 / N4 / N5 verify | Fixed | Every database is opened read-only; `knowledge.db` is required; empty-input checks fail; tables are compared as multisets |
| N2 sidecar trust | Fixed for future releases | Package and mapping evidence hashes are recorded in `summary.json` and checked during packaging and restore. The stock Xeol check result is retained in the evidence bundle |
| Low findings | Fixed | `latest.json` pointer: atomic, monotonic and fsynced. Collection: streaming downloads with deadlines; batches survive a bad filename. Also fixed: Debian names escaped, .NET 1.0–3.0 dates, OSV native version equality, month-precision preceding phases, no `assert` gates, report link allowlist, vendor audit inventory, NVD pagination, nested Apple list items, registry URL encoding |
| Committed `database/xeol.db` data issues | Not rebuilt | The builder fixes apply to the next refresh. Rewriting the committed database by hand would break its recorded build evidence |
| Repository growth | Mitigated | `refresh.yml` can publish attested GitHub Releases. Whether to stop committing databases is the owner's decision |

Remaining known limits:
- Behind an HTTPS proxy the proxy resolves names, so the private-address check relies on the proxy's own egress policy. Without a proxy, the collector now checks the address it actually connected to, which closes the DNS-rebinding gap.
- A restore that fails partway leaves its destination directory in place.
- Releases validated before these changes lack `release_hashes`, so the report shows them as not bound.

## Merge with main at 518fce9

The December 4 commits on `main` (Subversion support review, AWS calendar comparison, mapping replay, rejected-update check, December 4 database) were merged and reviewed:

- `check-mapping-replay.py` reproduces the published mapping database exactly and now runs in `checks.yml`; `database/SHA256SUMS` verifies. The new rejected-update check in `check-xeol-compat.py` runs inside the refresh, before the pointer moves.
- The December 4 `xeol.db` changes 8,782 cycle rows (catalog refresh plus Subversion) and adds one CPE, `cpe:2.3:a:apache:subversion`. Products, PURLs and vulns are unchanged.
- **Fixed:** the Subversion NVD dictionary request was mandatory, so one NVD outage or rate limit failed the whole refresh. A failed request now withholds only the CPE mapping; a missing record or a changed anchor still stops the build.
- **Fixed:** `subversion.apply` leaked `StopIteration` when the product left the catalog.
- **Fixed:** the Subversion validation raised `KeyError` when the summary lacked its review; it now records a failed check with a reason.
- **Not yet applied to the published database:** the December 4 database was built before the scanner-spelling and deduplication fixes. It still has 192 duplicate `(purl, product)` rows and 6 unmatchable `pkg:npm/@scope/...` rows; the next refresh from this branch removes the duplicates and adds the `%40` spellings. The 16 stale legacy Terraform cycles remain: no PURL or CPE reaches them, so they never produce findings.

## PR CI: vendored semver advisory

The new `checks.yml` vendor-audit step failed on its first run. OSV returned GHSA-3qgw-g8j9-rcg4 (CVE-2026-140095, published 2026-11-30): a super-quadratic ReDoS in semver `<= 3.1.2`'s `_LAST_NUMBER` regex, reached via `Version.bump_build()`. The NuGet comparator calls only `parse` and comparison, so the ETL was not exposed.

- The retained copy was re-vendored from the semver 3.1.3 sdist. The sdist hash matches PyPI. Only `version.py` and `__about__.py` differ.
- 3.1.3 rejects version strings over 50 characters, and the range evaluator records those as `unknown`.
- 3.1.3 also deprecates comparing a Version with a str for equality. The retained NuGet corpus passes with `-W error::DeprecationWarning`.
- `scripts/audit-python-vendor.py` now names each advisory and its package.
- `checks.yml` keeps the OSV response as an artifact when the job fails, and runs unit tests even after the audit fails.
