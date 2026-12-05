# Getting started

This guide covers source setup and use of an existing database release. To create a release from public sources, follow [Build the database](BUILD_DATABASE.md). The [ETL reference](ETL.md) explains how that build works.

Commands assume Bash on Linux and the repository root as the working directory. Python 3.12 and system `dpkg` are required for the documented checks and Debian/Ubuntu evaluation. Additional Python package installation is not required.

## Source-only setup

Clone the GitHub repository:

```bash
git clone https://github.com/glnewton/xeol-maintained.git
cd xeol-maintained
python -m unittest discover -s tests -v
python scripts/check-docs.py
```

These checks require no downloaded dataset. For an offline source handoff, use the [archive or Git bundle instructions](SHARING.md#recipient-instructions).

## Install a separately supplied data release

For the scanner, use the [committed December 4 database](sources/2026-12-04-r2/README.md#use-the-committed-output). The following steps install the full evidence database for Python queries. Obtain the artifacts and trusted checksums from the release maintainer.

The [complete source inventory](sources/2026-11-17/README.md) records the inputs used for the latest evaluated release. Queries require the database; reproducing that release also requires the separately supplied foundation and complete raw-source evidence archive. See [source availability](DATA_SOURCES.md#source-availability-and-retention).

1. Create a directory for the supplied release:

   ```bash
   XEOL_RELEASE=releases/imported
   mkdir -p "$XEOL_RELEASE"
   ```

2. Place `knowledge.db.gz`, `xeol-db.tar.gz`, `summary.json` and `validation.json` in that directory. Retain the accompanying manifests, evidence and diagnostics for review. Verify the supplied files against the release's trusted checksums.
3. Decompress the full database once:

   ```bash
   python - "$XEOL_RELEASE" <<'PY'
   import gzip
   import shutil
   import sys
   from pathlib import Path

   release = Path(sys.argv[1])
   with gzip.open(release / 'knowledge.db.gz', 'rb') as source:
       with (release / 'knowledge.db').open('xb') as output:
           shutil.copyfileobj(source, output)
   PY
   ```

The exclusive `xb` mode preserves an existing database. Reuse an already unpacked file instead of repeating decompression. The [recorded November 17 evidence](evidence/2026-11-17/README.md) supplies hashes for that specific release.

For a release built locally, select its path instead:

```bash
XEOL_RELEASE="$(python -c 'import json; print(json.load(open("latest.json"))["release"])')"
```

## Query packages and SBOMs

With `XEOL_RELEASE` set to the installed or built release:

```bash
python src/query.py --db "$XEOL_RELEASE/knowledge.db" \
  package 'pkg:pypi/django@4.2.0'

python src/query.py --db "$XEOL_RELEASE/knowledge.db" \
  vendor 'Access 2010'

python src/query.py --db "$XEOL_RELEASE/knowledge.db" \
  sbom examples/inventory.cdx.json --strict-unknown
```

The last command intentionally returns exit code 2 when an example component cannot be classified. Use `python src/query.py --help` for the available query types and options.

The `sbom` command requires a recognised format marker, which also selects the inventory:

| Format | Marker | Inventory |
| --- | --- | --- |
| CycloneDX JSON | `bomFormat: "CycloneDX"` | `metadata.component` and `components`, including nested `components` |
| SPDX 2.x JSON | `spdxVersion` beginning `SPDX-` | `packages` |
| Syft JSON | `artifacts` with `schema` or `descriptor` | `artifacts` |

Other collections in the document are ignored, so an empty `artifacts` list does not hide CycloneDX `components`. A document with conflicting markers, no marker (including SPDX 3.0 JSON-LD) or no components is rejected with exit code 3: an empty inventory cannot show that nothing is EOL. The input limits are 256 MiB per file, 64 levels of component nesting and 100,000 components. A component with a malformed field, such as a non-array `cpes`, is reported as `unknown` with `invalid_identifier` coverage; other components are still assessed.

Distributor evaluation requires exact package and suite context, for example:

```bash
python src/query.py --db "$XEOL_RELEASE/knowledge.db" package \
  'pkg:deb/debian/mariadb-server@1:10.11.6-0+deb12u1' --distro debian:bookworm
```

`--scope upstream` explicitly selects the upstream project policy. See [applicability and context](APPLICABILITY.md) for distributor, vendor, host and advisory evaluation.

## Interpret results and exit codes

Lifecycle results use three states:

| State | Meaning |
| --- | --- |
| `eol` | Applicable evidence establishes that the selected lifecycle has ended |
| `supported` | Applicable current evidence establishes support for the selected lifecycle and scope |
| `unknown` | Identity, version, source freshness or required context does not justify a verdict |

Inspect coverage, reasons, source times and scope alongside the state. An absent end date alone does not establish support. Registry deprecation, vulnerability applicability, vendor entitlement and upstream lifecycle are separate evidence categories.

| Exit code | Meaning |
| --- | --- |
| 0 | Successful query under the selected policy flags |
| 1 | EOL found when `--fail-on-eol` is enabled, or an affected OVAL definition with `--fail-on-affected` |
| 2 | Unknown found when `--strict-unknown` is enabled; takes precedence over EOL |
| 3 | Invalid input or an execution error: invalid arguments, a missing or unreadable file, malformed JSON, an unrecognised or empty SBOM, an SBOM over an input limit, or any unexpected failure |

By default, valid queries exit 0 even when the result is EOL or unknown. Both policy flags work before or after the subcommand. Exit code 3 always reports `{"status": "error", "error": ...}` on standard error and never means a finding. A malformed component inside a valid SBOM is an `unknown` result, not exit code 3.

Lifecycle and advisory queries apply a five-day freshness policy. Older snapshots can return `unknown` even when their original validation passed. Vendor and registry observations retain their evidence with freshness information; stale distributor evidence cannot establish current support. Source freshness is evaluated per evidence type.

## Build and use the patched scanner

Build the scanner with the tested Go 1.27.4 toolchain:

```bash
scripts/build-scanner.sh
```

Set `GO_BIN` to the compiler executable when it is not on `PATH`. The script downloads the pinned upstream source and dependencies, runs targeted checks and creates `bin/xeol`. See [scanner build prerequisites](BUILD_DATABASE.md#3-build-the-maintained-scanner).

With `XEOL_RELEASE` set as above, import the compact archive into an isolated project cache:

```bash
export XEOL_DB_CACHE_DIR="$PWD/.xeol-cache"
export XEOL_DB_AUTO_UPDATE=false
export XEOL_DB_VALIDATE_BY_HASH_ON_START=true
export XEOL_CHECK_FOR_APP_UPDATE=false
export XEOL_API_KEY=''

bin/xeol db import "$XEOL_RELEASE/xeol-db.tar.gz"
bin/xeol db status
bin/xeol sbom:examples/inventory.syft.json -o json -l 0d
bin/xeol purl:examples/packages.purl -o json -l 0d
```

For an archived release that exceeds Xeol's age limit, set `XEOL_DB_VALIDATE_AGE=false` only in the isolated cache session used for historical replay. Review any personal Xeol configuration when using an existing environment.

The legacy scanner defaults to a one-year lookahead; `-l 0d` selects EOL through today. `--fail-on-eol-found` returns exit code 1 on a finding. A findings-only report cannot distinguish supported from unknown when it produces no finding. Use Python queries or the maintained Go `assess` interface for explicit lifecycle states; [applicability](APPLICABILITY.md) documents the latter.

The scanner's `--show-vuln-count` uses historical vulnerability rows. Current advisory evaluation is available through the full evidence database. Package-only authenticated uploads are rejected; local package and SBOM assessment requires no HeroDevs account.

## Use the official Xeol CLI

Use the stock Xeol v0.10.8 binary with the same cache and hash settings above. Import the archive and scan a Syft SBOM through Xeol's existing interface:

```bash
xeol db import "$XEOL_RELEASE/xeol-db.tar.gz"
xeol db status
xeol sbom:examples/inventory.syft.json -o json -l 0d
```

Stock Xeol applies its own version matching and findings logic. Use the maintained scanner for additional input handling and `knowledge.db` with `xeol assess` for source-aware lifecycle states. See [Update listing and stock verification](OPERATIONS.md#xeol-update-listing-and-stock-verification) for `db list`, `db check` and `db update`.

## Fetch and build current data

Follow [Build the database](BUILD_DATABASE.md) for prerequisites, the complete refresh command, expected outputs, validation and troubleshooting. Its recommended entry point is `python src/refresh.py`; a default full refresh requires a built scanner and a clean source checkout.

## Rebuild from retained inputs

Historical reproduction requires the exact foundation, complete source snapshot, builder and runtime. The compressed database by itself does not contain all rebuild inputs.

Use [the complete rebuild-handoff procedure](OPERATIONS.md#preserve-a-complete-rebuild-handoff) to restore an evidence archive, or [reuse a complete source snapshot](BUILD_DATABASE.md#reuse-a-complete-source-snapshot) with a prepared checkout. Restore the [base without network](OPERATIONS.md#restore-the-base-without-network) before an offline run when the uncompressed foundation is absent.

Current freshness gates can reject historical inputs. The [reproducibility section](OPERATIONS.md#reproducibility) distinguishes reconstruction of historical bytes from a current assessment.
