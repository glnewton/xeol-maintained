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
- The private-address check resolves DNS separately from the connection, so DNS rebinding could get past it, and the check is skipped behind an HTTPS proxy.
- A restore that fails partway leaves its destination directory in place.
- Releases validated before these changes lack `release_hashes`, so the report shows them as not bound.
