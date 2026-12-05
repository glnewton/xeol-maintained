# Comprehensive review — commit c75b427 (2026-12-02)

Scope: full repository and the committed `database/` artifact. Read-only review; no code changed. Items marked **[verified]** were re-checked against source after the parallel reviews.

Baseline: 84/84 tests pass; `scripts/check-docs.py` passes (350 links); `database/SHA256SUMS` verifies; tarball contains byte-identical `xeol.db`, reproducible (mtime 0, uid 0); `PRAGMA integrity_check` = ok; no orphan rows.

## Committed database

Faithful to input: all 490 endoflife.date products and 9,493 cycles match `inputs/products-full.json` (EOL date/flag, latest release, LTS) with zero missing, extra or duplicate cycles. "Not EOL" is encoded as `eol='9999-12-31', eol_bool=0` (intentional; satisfies the CHECK constraint).

1. Stale legacy Terraform product: `permalink='terraform'` has 19 Go-formatted cycles ending at 1.15 (input is at 1.17), two with `eol='0001-01-01 00:00:00+00:00'`, `support` NULL, `lts` ''. No PURLs/CPEs map to it, so it is unreachable dead data rather than a false positive. `query.py` special-cases `0001-01-01`. `terraform-provider-aws` is in the same state. Quarantine instead of shipping.
2. 192 exact duplicate `(purl, product_id)` rows (e.g. `pkg:brew/consul`, `pkg:golang/github.com/hashicorp/consul`) — possible duplicate findings in stock Xeol.
3. 99 case-only PURL variants (`pkg:npm/jQuery` vs `jquery`, `pkg:nuget/Walter.Web.FireWall` vs `...Firewall`). npm is lowercase-only; NuGet is case-insensitive.
4. 16,332 duplicate `(product, release_cycle)` groups, all on historical `pkg.xeol.io` components (e.g. one `3.10` ×10 with different release dates). Inherited from the foundation; scanner choice among them is arbitrary.
5. ~60 MB of binaries committed (`xeol.db` 47.5 MB, near GitHub's 50 MB warning); tarball duplicates the DB. Each refresh adds ~12 MB compressed permanently. Prefer Release assets or LFS.

## High

- **H1. GIT ranges miss re-introduced vulnerabilities [verified]** — `src/git_ranges.py:131-144`. `included = any(introduced ⊑ installed)`, `fixed = any(fixed ⊑ installed)`, result `included and not fixed`. Events `introduced A, fixed B, introduced C, fixed D` on a linear history give "not affected" at C (should be affected). SEMVER path is correct. Fix: pair each introduced with its descendant fixed, or return unknown for multi-introduced + fixed. Add a test.
- **H2. Deeply nested SBOM exits 1 ("EOL found") [verified]** — `src/query.py:858-973` recursive `walk()`; handler at `:1086` omits `RecursionError`. CycloneDX nested ~1,000 deep (~50 KB) → traceback, exit 1; with `--fail-on-eol` indistinguishable from a real finding. Documented contract is exit 3. Fix: iterative walk with depth/count caps; catch broadly in `main`, return 3.

## Medium

Correctness
- **M1. PURL respelling** — `core.py:47-51` re-encodes PURLs; 64 new scanner rows exist only in a spelling that differs from source/history (`@strapi` vs `%40strapi`; `repository_url=cgr.dev%2F...`; new Go rows unencoded while 9,132/9,171 historical Go rows use `%2F`). Whether stock Xeol matches them is unverified; `verify.py` has no scoped-npm/Go/OCI case. Fix: store source literal in `purls`, canonical in `identity_map`.
- **M2. Cross-ecosystem name linking** — `build.py:286-290, 331-335, 493-510` link legacy→current by bare name: 19 false "exact source coordinate" links (npm `redis`→Redis server, PyPI `node`→Node.js, crates `numpy`→PyPI numpy). Affects work queue, not matching. `cpe_targets.get(p["name"])` looks up a name in a CPE-keyed dict, so the CPE method never fires.
- **M3. EOL-day semantics differ** — endoflife path `eol <= today` (`query.py:353,421`) vs vendor path `today > high` (`vendor_policy.py:137`, as documented in APPLICABILITY.md). Both use undocumented UTC date.
- **M4. Empty/unrecognised SBOMs exit 0 under `--fail-on-eol`** — `{}`, SPDX 3.0 JSON-LD, CycloneDX with only `metadata.component`; `{"artifacts": [], "components": [EOL]}` also 0 (artifacts shadows components).
- **M5. One malformed field discards the SBOM** — `query.py:926-939`: `"cpes": 5` raises outside the per-component try; `"cpes": "cpe:..."` iterates characters.
- **M6. Default qualifiers unmap components** — `?type=jar` (PURL default, emitted by CycloneDX Maven) → unmapped → exit 0. Retaining qualifiers is documented; spec defaults could be normalised.

Security / supply chain
- **M7. `restore` trusts the bundle it verifies [verified]** — `restore.py:88-158`: hashes come from the bundle's own `build-context.json`; `evidence_sha256` reported, never compared; unlisted files accepted (a planted `src/json.py` shadows stdlib under `refresh.py`); restored `bin/xeol` executes. Fix: external expected hash, reject unlisted files, `python -I`.
- **M8. HTTPS downgrade via redirect [verified]** — `collect.py:93`, `:264`: `https://` checked on initial URL only; urllib follows to http/ftp. Remote-supplied policy URLs may name any host including loopback/private. Fix: https-only redirect handler, assert `final_url`, private-address rejection.
- **M9. Actions pinned by tag, not SHA** — checkout@v4, setup-python@v5, setup-go@v5, upload-artifact@v4; `persist-credentials` default true. `contents: read` limits impact.
- **M10. GitHub rate limit fails the refresh** — ~30 unauthenticated `api.github.com` calls per run (limit 60/h); 403 not retried; `identity_rules.verified()` makes every file mandatory. Fix: send `GITHUB_TOKEN`, honour `x-ratelimit-reset`.

Validation
- **M11. `verify.py` creates files and has vacuous checks** — opens release DB and `--base` read-write (creates empty files), falls back to compact `xeol.db` which can never pass; `published_current_cycles_match_evidence`, `reviewed_artifact_identities_have_publisher_evidence`, `all_historical_purl_strings_preserved` pass on empty input. Fix: `mode=ro` URIs, minimum row counts.

## Low

- `latest.json` can regress to an older snapshot; concurrent runs share `latest.json.tmp`; no fsync. Stock compat check and coverage delta run after pointer flip, outside the evidence hash. Add a workflow `concurrency:` group.
- An unsafe remote filename aborts the whole download batch; `status: 200` set before the write; 400 MB downloads buffered in memory; no per-request total deadline.
- Debian Bookworm literals fed to `re.fullmatch` with Trixie regexes: `re.fullmatch('libstdc++6','libstdc++6')` is None [verified].
- .NET 3.0/2.0/1.0 lose vendor dates via `removesuffix(".0")` [verified, `build.py:516`].
- OSV `versions` membership by string (PyPI `1.0` ≠ `1.0.0`).
- `parse_purl` doesn't lowercase qualifier keys or accept uppercase scheme; Cargo `-`/`_` not folded.
- Month-precision preceding phase returns `not_started` instead of unknown.
- `assert` as release gates in `build.py`/`compare.py` (stripped by `-O`).
- Unencoded version splicing into PURLs; unquoted registry path segments; Microsoft regex unescaped dots.
- `report.py` escapes correctly but no `href` scheme allowlist.
- Connection leaks on error paths; `tests/test_core.py:98` causes the test ResourceWarning.
- Vendor audit ignores unlisted `_vendor` files; `freshness.py` message hardcodes "five-day"; `advisory_bulk_feeds: 8` hardcoded.
- Docs drift: ETL.md "rejects invalid dates" (only releaseDate/eolFrom), "exact ecosystem coordinate" (contradicted by M2); GETTING_STARTED exit table wrong for H2/M5.

## Test gaps (by risk)

1. GIT re-introduction / multi-branch fixes.
2. CLI exit 1/2 and precedence, empty SBOM, deep nesting, malformed field types (`test_query_cli.py` covers exit 3 only).
3. Scanner cases for Go module paths, scoped npm, OCI with qualifiers.
4. `build.py` cross-ecosystem linking, .NET channel mapping.
5. EOL-day boundary across all paths.
6. `verify.validate`, `report.py`, `compare.py`, `backlog.py` (untested).

## Done well

- Hardened extraction (`restore.extract`: links, absolute, `..`, duplicates, size, `O_EXCL`); scanner `os.OpenRoot` with caps.
- Scanner patch removes go-getter git/s3/hg/gcs transports; pinned-commit build with `GOTOOLCHAIN=local`, `-mod=readonly`.
- Hash-pinned foundation, stock Xeol v0.10.8 and vendored parsers; licences retained; parsers tested against upstream corpora.
- Parameterised SQL; read-only CLI DB; single-transaction build; atomic release replacement.
- Consistent three-valued results; OVAL absence only with declared complete inventory; dpkg for Debian comparison; correct OSV `limit`/`last_affected`/ordering.
- Deterministic packaging; `latest.json` advances only after validation.

## Suggested order

H1, H2 → verify M1 against stock Xeol → M7, M8 → M4/M5/M11 with exit-code tests → M9/M10.
