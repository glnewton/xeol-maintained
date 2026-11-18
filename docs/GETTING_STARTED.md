# Getting started

All commands assume your shell is in the repository root. Use Bash on Linux for the scanner build and shell examples. The Python code uses only the standard library. Python 3.12.14 and SQLite 3.53.1 were used for the recorded November 13 build; the workflow selects Python 3.12, whose bundled SQLite version may differ.

The current tested scanner toolchain is Git plus Go 1.27.4; the original November 13 build used Go 1.22.12. Python needs no package installation; pinned version parsers and licenses are retained in the source. Debian/Ubuntu comparisons and semantic tests invoke system `dpkg`. Docker and a HeroDevs account are not required for building data or querying SBOMs. Image scanning may require a compatible image source; see `bin/xeol --help` after building.

## Source-only setup

With access to the private GitHub repository, clone the source and run the contributor checks:

```bash
git clone https://github.com/glnewton/xeol-maintained.git
cd xeol-maintained
python -m unittest discover -s tests -v
python scripts/check-docs.py
```

Private access requires GitHub authentication and an invitation or another access grant. See [private GitHub hosting](SHARING.md#private-github-hosting) for access and contribution instructions.

For an offline handoff, extract `xeol-maintained-code.tar.gz` or `xeol-maintained-code.zip`, then enter `xeol-maintained/`. A source archive has no Git history. To preserve history instead, run `git clone /path/to/xeol-maintained.bundle xeol-maintained`, replacing `/path/to/` with the supplied bundle's location. Configure a collaboration remote separately when cloning from a bundle.

## Install a separately supplied data release

The code archive contains **no database**. Obtain the database and evidence artifacts from the person sharing the project or a future release publisher. No permanent public download service is configured.

For the current evaluated snapshot, place `knowledge.db.gz`, `xeol-db.tar.gz`, `summary.json`, and `validation.json` under `releases/maintained-2026-11-17-r2/`. Compare their hashes with the [recorded evidence](evidence/2026-11-17/README.md) or the matching release manifest before using them. From the repository root:

```bash
python - <<'PY'
import gzip
import pathlib
import shutil

release = pathlib.Path('releases/maintained-2026-11-17-r2')
target = release / 'knowledge.db'
with gzip.open(release / 'knowledge.db.gz', 'rb') as source, target.open('xb') as output:
    shutil.copyfileobj(source, output)
PY

python src/query.py --db releases/maintained-2026-11-17-r2/knowledge.db \
  package 'pkg:pypi/django@4.2.0'
python src/query.py --db releases/maintained-2026-11-17-r2/knowledge.db \
  vendor 'Access 2010'
python src/query.py --db releases/maintained-2026-11-17-r2/knowledge.db \
  sbom examples/inventory.cdx.json --strict-unknown
```

The exclusive `xb` mode prevents overwriting an existing database. To repeat a query, reuse the unpacked file without running the decompression step again. An old snapshot can return `unknown` because of the five-day lifecycle freshness gate, even when its historical validation passed. Validation results describe the time they were run.

## Interpret results and exit codes

The query tool returns JSON. Package/product lifecycle states are `eol`, `supported`, or `unknown`; coverage and reason explain what evidence was available. An explicit source statement that a cycle is not EOL may yield `supported` without a deadline. An absent date by itself does not establish support.

- By default, successful query commands exit **0** even for EOL/unknown. Add `--fail-on-eol` to exit **1** on EOL, or `--strict-unknown` to exit **2** on unknown. Both options work before or after the subcommand; unknown takes precedence when both apply.
- Queries with `--strict-unknown` exit **2** when at least one component is unknown. They still print the JSON report. This is expected for the example inventory, which includes an unresolved ZIO identity.
- Invalid input, missing files and execution errors exit **3**, separately from policy results.
- `--db` must refer to `knowledge.db`. The compact export is rejected because required evidence tables were deliberately removed.

The Python query paths share a five-day freshness policy. Stale/missing/future lifecycle and advisory evidence cannot produce a current verdict; registry/vendor rows retain their evidence with `freshness.usable=false`, and stale distributor policy cannot establish support. This does not make a legacy Go report equivalent to the Python evidence interface.

Distributor example, requiring `dpkg` on the machine running the query:

```bash
python src/query.py --db releases/maintained-2026-11-17-r2/knowledge.db package \
  'pkg:deb/debian/mariadb-server@1:10.11.6-0+deb12u1' --distro debian:bookworm
```

`--scope upstream` explicitly asks for the upstream project's policy. It does not establish the distributor's support obligation. See [scope limitations](KNOWN_ISSUES.md#xeol-005-distributor-context-is-partial).

## Build and use the patched scanner

The November 15 [assessment guide](APPLICABILITY.md) documents Go `assess` with explicit supported/unknown states, vendor phases and host-level Ubuntu OVAL evaluation. Rebuild with current code for the new OVAL graph and Debian source-version/architecture metadata; older snapshots return unknown where that evidence is absent.

First install the tested Go compiler and Git. The first run downloads the pinned scanner source and Go dependencies:

```bash
scripts/build-scanner.sh
```

If `go` on your PATH is not the intended compiler, use `GO_BIN=/absolute/path/to/go scripts/build-scanner.sh`. The binary is written to `bin/xeol`; the source checkout remains under `scanner/`.

Import a separately installed release and scan a Syft JSON example with an isolated cache:

```bash
export XEOL_DB_CACHE_DIR="$PWD/.xeol-cache"
export XEOL_DB_AUTO_UPDATE=false
export XEOL_DB_VALIDATE_AGE=false
export XEOL_DB_VALIDATE_BY_HASH_ON_START=true
export XEOL_CHECK_FOR_APP_UPDATE=false
export XEOL_API_KEY=''

bin/xeol db import releases/maintained-2026-11-17-r2/xeol-db.tar.gz
bin/xeol db status
bin/xeol sbom:examples/inventory.syft.json -o json -l 0d
```

The age override is necessary for this **mixed-age research database**: metadata deliberately retains the historical foundation's age. It does not make old rows current. Hash validation stays enabled. The explicit empty API key uses local operation; also review any personal Xeol config before running these commands.

The Go scanner defaults to a one-year lookahead; `-l 0d` selects EOL through today. Its `--fail-on-eol-found` flag exits 1 on a finding. A report with no finding can mean supported, unmapped, withheld, or unmatched version. Use the Python query for an explicit unknown state and scoped evidence. The scanner's `--show-vuln-count` uses retained historical rows, not the current OSV evidence database.

Both `sbom:` and `purl:` input paths work in the maintained November 14 scanner. For example, `bin/xeol purl:examples/packages.purl -o json -l 0d`. Package-only uploads with an API key are explicitly rejected before network access; the [resolved issue](KNOWN_ISSUES.md#xeol-013-direct-purl-scans-crash-the-inherited-cli) retains the history. The Python query also accepts CycloneDX and SPDX inventories; that does not establish identical input support in the pinned Go CLI.

## Fetch and build current data

Allow network access and enough local disk for both inputs and outputs. The recorded source snapshot is about 620 MiB, the complete release directory about 1.5 GiB, and the Go toolchain, modules, compiler cache, and temporary database copies add more. Reserve **at least 6 GiB free**, preferably more when retaining multiple releases. Exact usage and duration grow with upstream feeds; the workflow's 60-minute timeout is a limit, not a completion guarantee.

For full scanner validation, build the scanner first. To allow a build without it, select `python src/refresh.py --data-only`; the validation report explicitly records the skip.

```bash
scripts/build-scanner.sh
python src/refresh.py
```

The refresh command:

1. Downloads and hash-verifies the July base if needed.
2. Collects current lifecycle, policy, vendor, distributor, registry, and eight OSV ecosystem feeds into a new timestamped source directory.
3. Builds, packages, validates, and writes the resource backlog into a new release directory.
4. Advances local `latest.json` only when the configured checks pass.

A required missing source, corrupt input, parse error, or failing validation stops promotion. Optional collection failures remain visible in manifests and `source-exceptions.json`. Inspect them before distributing a release.

`latest.json` contains a relative release path. To find it:

```bash
python -c 'import json; print(json.load(open("latest.json"))["release"])'
```

Use that printed path in place of `releases/maintained-2026-11-17-r2` in query commands for the new release.

## Rebuild from retained inputs

You need **both** the exact base and the complete source evidence snapshot. The compressed current database alone is not enough. `source-evidence-2026-11-13.tar.gz` has paths starting with `sources/2026-11-13/`; extract it under `data/`. Restore the July archive separately using [operations instructions](OPERATIONS.md#restore-the-base-without-network).

```bash
mkdir -p data
tar -xzf /path/to/source-evidence-2026-11-13.tar.gz -C data
python src/refresh.py --sources data/sources/2026-11-13 \
  --out "$PWD/releases/local-rebuild"
```

Choose a previously unused output directory **inside the repository root**; custom `--out` paths outside `--root` are not supported by local pointer generation. A reused output is rejected. Without `data/base/xeol.db`, `refresh.py` attempts a network download even if a base archive is already on disk. Restore the verified base first for an offline run. CLI validation now uses the project's included public Syft fixture and a built binary; it no longer requires the upstream checkout. Building the binary still needs the pinned source.

Exact output-byte equality is established only for retained inputs and the tested Python/SQLite runtime. New collection times, changed upstream data, runtime versions, or intentionally changed source code can change hashes. See [reproducibility](OPERATIONS.md#reproducibility).
