# Follow-up review — origin/main at 0f70d62 (2026-12-04)

Compared with the [December 2 review](2026-12-02-comprehensive-review.md) at c75b427. Five new commits, 38 files, +23,306 lines.

Baseline: 97/97 tests pass (was 84); `check-docs.py` passes (374 links); all 9 `database/SHA256SUMS` entries verify; both new SQLite files pass `integrity_check`.

## What changed in the database

- **The scanner database did not change.** `xeol.db` (`38cef2ee…`), `metadata.json` and `xeol-db.tar.gz` are byte-identical. All five findings about the committed database from December 2 still apply: the stale Terraform product with the `0001-01-01` EOL date, the 192 duplicate PURL rows, the 99 PURLs that differ only by case, the 16,332 repeated cycles, and the binary growth.
- **New `package-evidence.db`** (11.6 MB) holds 401 requests:
  - deps.dev: 164 packages observed and 1 unavailable (`grails`, 404), giving 154,193 version rows. Every observed package has exactly one default version.
  - Scorecard: 144 repositories observed and 38 unavailable. 45 of the 182 initial requests returned 404 and were retried through the GitHub API to get the repository's canonical name. That produced 9 retries, of which 7 succeeded.
  - There are no `invalid_response` outcomes.
  - Scorecard scan dates range from 2026-02-18 to 2026-12-02. Some reports are about 10 months old; `scan_freshness` exposes this.
- **New `mapping-evidence.db`** (0.4 MB) holds 18 sources and 1,707 observations: AWS calendars, Repology, NVD CPE and Apple.
  - Two NVD queries (cockroachdb, ghc) returned `no_records`.
  - No Cisco API pages were collected, because no token was set.
  - There are 8 Debian matches (`mapping-debian-matches.csv`).
- **New inputs:** `inputs/package-evidence-inputs.tar.gz` (3 MB), `package-evidence-sources.json` and `mapping-evidence.json`. With them, `database/` is now about 75 MB, and each refresh adds to history permanently.

## New findings

### Medium

- **N1. GitHub rate limit is now exceeded by design (worsens M10).**
  - The scanner build makes 31 unauthenticated `api.github.com` requests (`sources-manifest.json`).
  - The package-evidence collector adds one per Scorecard 404 (`package_evidence.py:106-111`): 45 on December 2.
  - That makes 76 per refresh, above GitHub's 60-per-hour unauthenticated limit. The identity-rule requests are mandatory, so the first refresh only degrades Scorecard coverage. A rerun within the hour fails validation.
  - Failed lookups silently become `unavailable`, so Scorecard coverage varies with the IP's remaining quota and is not reproducible.
  - Fix: authenticate with `GITHUB_TOKEN`, and treat a 403 with `x-ratelimit-remaining: 0` as retryable.
- **N2. The committed sidecar databases are outside the scanner release's evidence chain.**
  - `docs/sources/2026-12-02/summary.json` has no `package_evidence_sha256` or `mapping_*_sha256`.
  - The supplement was built 21 hours after the scanner release (builder revision `59dccad`) and is tied to it only by its own validation JSON and `SHA256SUMS`.
  - That is acceptable if it is documented as a separate release, but `restore.py`'s trust gap (M7) applies to it as well.
  - Fix: either rebuild in a single run so `release_evidence_sha256` covers everything, or document each supplement's trust anchor explicitly.

### Low

- **N3. Scorecard canonical-name lookup trusts the GitHub `full_name` without further checks.** A transferred repository resolves to its new owner (`canonical_repo` only checks that the names match ignoring case). In the current code a transfer to a different owner is rejected, which is correct, but renames that change more than case are never followed. This is conservative; just note it in the documentation.
- **N4. `verify.py` attaches `mapping-evidence.db` read-write** (`verify.py`, `ATTACH DATABASE ? AS standalone`). This repeats M11. If the file is missing, `sha()` raises before that point, so the check crashes instead of returning `False`. The package-evidence check correctly uses `?mode=ro`.
- **N5. The table-equality checks use `EXCEPT`, which compares sets.** Duplicate rows would go undetected. Package evidence also compares row counts in one direction; mapping evidence does not compare counts at all.
- **N6. Ambiguous identity in the Repology mapping.** Both `varnish` and `vinyl-cache` map to Debian `varnish 7.1.1-2+deb12u1` (`mapping-debian-matches.csv`). The upstream project was renamed (Varnish Cache became Vinyl Cache), so one source package now backs two policies. This needs a review decision, not an automatic link.
- **N7. `debian_matches` depends on Repology's `origversion` and `subrepo='<suite>/main'`.** All 17 Debian rows have `origversion` today, but packages in `contrib`/`non-free` or the security suite (`bookworm-security/main`) are excluded without any warning.
- **N8. Apple HTML parser:** nested `<li>` elements reset the collected text, so a nested list would yield a truncated model name. No current impact was observed.
- **N9. `mapping_evidence.collect` → `api()`** writes the response body directly, without a temp file and rename (unlike `Collector`). An interrupted write leaves a partial file whose hash won't match. Replay then fails loudly, so there is no silent corruption.
- **N10. NVD `resultsPerPage=2000` without pagination.** A larger result set is correctly rejected as incomplete, but then the policy gets no evidence at all. Paginate instead.

### Done well in the new code

- **Request and response validation:** each deps.dev and Scorecard response is checked against its request, rejecting a different package key or repository, duplicate versions, timestamps without a time zone, out-of-range scores, or a missing commit.
- **Offline replay:** the inventory of planned versus attempted requests is enforced in `build.py`, so a partial collection cannot produce a supplement.
- **Cisco token handling:** the token is sent only in a header with redirects disabled (`NoRedirect`), and is never written to the URL or manifest.
- **Request pacing:** per-host intervals for Repology (1.1 s) and NVD (6.1 s) respect their published rate limits.
- **Safe file handling:** inputs are verified by hash with path-containment checks (`Path(name).name == name` and `is_relative_to`). Output is created in a temp directory and published with `os.link`, so it never overwrites an existing file.
- **Read-only queries:** `package_evidence.py query` opens the database with `?mode=ro`, and `query.py` returns supplement evidence only for exact bare identities.

## Status of the December 2 findings

None of the December 2 code findings are addressed by these commits. `git_ranges.py`, the SBOM walk in `query.py`, the trust checks in `restore.py`, the redirect handling in `collect.py`, the read-only opens in `verify.py` and the workflow action pins are all unchanged. H1, H2 and M1–M11 remain open, and N1 makes M10 worse.

## Suggested order (updated)

1. H1, H2.
2. N1/M10: authenticate GitHub API calls. This is now cheap and urgent.
3. Verify M1 against stock Xeol.
4. M7, together with N2's trust anchor.
5. M8.
6. M4, M5, M11 and N4, plus exit-code tests.
7. M9.
