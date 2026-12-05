# Build and release operations

Use a new source/output directory for each candidate and retain the previous release until its replacement has been reviewed. This guide covers candidate review, local selection, restoration and hosted operation. Start with [Build the database](BUILD_DATABASE.md) for a first build and the [ETL reference](ETL.md) for stage contracts. Review [known issues](KNOWN_ISSUES.md) when defining release scope.

## Manual refresh

From the repository root:

```bash
python -m unittest discover -s tests -v
python scripts/check-docs.py
scripts/build-scanner.sh
python src/refresh.py
```

The refresh atomically updates local `latest.json` after its checks pass and evidence is retained. This selection is automatic; it does not upload a public release. For candidate review before local selection, use the individual stages below.

Keep source manifests, errors and validation together. `src/report.py` is an optional local report generator, not part of `refresh.py`. It uses the selected release, manifests and coverage; a code-only checkout needs a separately installed release. Reproducibility evidence is optional and must match all four current output files before the report claims byte equality. A missing or mismatched reproducibility proof is not a verified reproducible release.

## Build a candidate without advancing latest

With a completed local release and its complete source snapshot available, select those inputs and a new candidate directory. Run the stages in order; the Bash settings stop the sequence on an error:

```bash
set -euo pipefail
XEOL_SOURCE_DIR="$(python - <<'PY'
import json
from pathlib import Path
release = Path(json.loads(Path('latest.json').read_text())['release'])
snapshot = json.loads((release / 'build-context.json').read_text())['source_snapshot']
print(Path('data/sources') / snapshot)
PY
)"
XEOL_CANDIDATE_DIR="releases/review-$(date -u +%Y-%m-%dT%H%M%SZ)"

python src/build.py --base data/base/xeol.db \
  --sources "$XEOL_SOURCE_DIR" --out "$XEOL_CANDIDATE_DIR"
python src/package_release.py "$XEOL_CANDIDATE_DIR"
python src/verify.py --release "$XEOL_CANDIDATE_DIR" \
  --base data/base/xeol.db --sources "$XEOL_SOURCE_DIR" \
  --scanner "$PWD/bin/xeol" --require-scanner
python src/backlog.py --base data/base/xeol.db \
  --source "$XEOL_SOURCE_DIR" --release "$XEOL_CANDIDATE_DIR"
python src/release_evidence.py --sources "$XEOL_SOURCE_DIR" \
  --release "$XEOL_CANDIDATE_DIR" --scanner "$PWD/bin/xeol"
```

Build the scanner first and commit intended source changes before retaining evidence. CLI validation uses the public fixtures included in the project. These individual commands do not update `latest.json`. Packaging is a one-time stage; running it again against an already packaged release is rejected. A failed stage can leave a candidate for diagnosis; choose a new output name when rerunning. Historical sources remain subject to current freshness gates.

For a data-only investigation, omit `--scanner` and `--require-scanner` from `verify.py`, and omit `--scanner` from evidence retention. The report records skipped scanner validation. A passing file without `checks.scanner_cases` did not run scanner integration checks and is not a full scanner-validated release.

## What to review

| Output | Questions |
| --- | --- |
| `summary.json` | Is the base hash expected? Are changed counts explained? Are code/source/runtime identities recorded for the handoff? |
| `validation.json` | Did all expected checks run and pass, including scanner cases when claimed? |
| `validation/scanner-cases.json` and command logs | Do positive and negative cases agree with the expected scope and identity? |
| `sources-manifest.json`, `osv-manifest.json` | Which exact bytes and source times were used? Were all eight advisory feeds retained? |
| `source-exceptions.json` | Is evidence missing, superseded, or partial? Is the resolution accurate? |
| `resource-backlog.csv`, `backlog.csv`, `review-actions.csv` | Which gaps closed or grew? Did a label match get mistaken for a verified mapping? |
| Full evidence database | Are provenance, precision, phases, quarantine and scoped query results preserved? |

The validator checks historical row preservation, reversible quarantine, provenance, SQLite integrity, source-cycle agreement, scope and checksums. It also compares the scanner export's schema with the baseline and verifies the archive layout, timestamps and undated non-EOL encoding. Scanner validation includes SBOM/PURL fixtures, reviewed artifact/version cases and policy/error/upload rejection checks. See `validation.json` and the retained diagnostics for each release's results.

`verify.py` opens `knowledge.db`, the `--base` database and every attached sidecar (including `package-evidence.db` and `mapping-evidence.db`) through read-only `file:…?mode=ro` URIs, so it never creates or changes them. `knowledge.db` is required; there is no fallback to the compact `1/xeol.db`. A missing required file makes `required_inputs_present` false, with the missing paths under `failure_reasons`, instead of raising. Checks that compare rows also fail on empty input: the base PURL list, the compared endoflife.date cycles and the reviewed artifact identities must each be non-empty. Sidecar tables must equal their imported copies as multisets: column lists, row counts and per-row multiplicity in both directions. `validation.json` records `release_hashes` for `1/xeol.db`, `knowledge.db` and `xeol-db.tar.gz`; `report.py` reports `all_validation_checks_pass` only when those hashes and `summary.json` still match the release files.

## Promote or roll back a reviewed local release

The normal refresh writes the pointer automatically. For the staged candidate above, review the release and then run the following in the same shell, where `XEOL_CANDIDATE_DIR` still identifies that candidate. The command requires passing full validation and matching database, archive and evidence hashes before replacing the pointer:

```bash
python - "$XEOL_CANDIDATE_DIR" <<'PY'
import hashlib
import json
import pathlib
import sys

root = pathlib.Path.cwd().resolve()
release = pathlib.Path(sys.argv[1]).resolve()
assert release.is_relative_to(root) and release != root
summary = json.loads((release / 'summary.json').read_text())
validation = json.loads((release / 'validation.json').read_text())
evidence = json.loads((release / 'evidence-manifest.json').read_text())
assert validation['passed'] and validation['checks'].get('scanner_cases') is True
assert validation['validation_level'] == 'data-and-scanner'
assert validation['scanner_validation']['status'] == 'passed'

def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

assert digest(release / '1/xeol.db') == summary['database_sha256']
assert digest(release / 'xeol-db.tar.gz') == summary['archive_sha256']
assert digest(release / 'knowledge.db') == summary['knowledge_database_sha256']
assert digest(release / 'knowledge.db.gz') == summary['knowledge_compressed_sha256']
assert digest(release / 'release-evidence.tar.gz') == evidence['sha256']
pointer = dict(release=str(release.relative_to(root)),
               database_sha256=summary['database_sha256'],
               archive_sha256=summary['archive_sha256'],
               source_generated_at=summary['source_generated_at'],
               validation_level=validation['validation_level'],
               release_evidence_sha256=evidence['sha256'], validated=True)
temp = root / 'latest.json.tmp'
temp.write_text(json.dumps(pointer, indent=2))
temp.replace(root / 'latest.json')
PY
```

For rollback, set `XEOL_CANDIDATE_DIR` to the previous reviewed release and use the same procedure. This changes local selection; scanner caches must import that release's archive explicitly. A rollback restores the selected historical behavior and does not reset source age. The checks bind bytes to a stored validation result; they do not authenticate an untrusted publisher.

## Restore the base without network

For `src/restore.py --compare-to`, the reference release may contain only `knowledge.db.gz` and `xeol-db.tar.gz`. The tool hashes decoded database bytes in a stream and checks any recorded summary hashes; it does not require duplicate uncompressed reference databases. The restored outputs are still compared as both databases and both compressed artifacts.

Place the separately supplied verified base archive at `data/base/baseline.tar.gz` (the sharing handoff also calls the same bytes `xeol-base-2026-07-23.tar.gz`). Then run:

```bash
python - <<'PY'
import hashlib
import json
import pathlib
import tarfile

root = pathlib.Path('data/base')
archive = root / 'baseline.tar.gz'
target = json.loads(pathlib.Path('historical-target.json').read_text())['actual_foundation']
with archive.open('rb') as stream:
    assert hashlib.file_digest(stream, 'sha256').hexdigest() == target['archive_sha256']
with tarfile.open(archive) as source:
    for name in ['xeol.db', 'metadata.json']:
        member = next(m for m in source.getmembers()
                      if pathlib.PurePosixPath(m.name).name == name)
        with source.extractfile(member) as data, (root / name).open('xb') as output:
            output.write(data.read())
with (root / 'xeol.db').open('rb') as stream:
    assert hashlib.file_digest(stream, 'sha256').hexdigest() == target['database_sha256']
PY
```

Run this in a fresh base directory containing only the archive. It writes named files instead of extracting arbitrary archive paths, and refuses to overwrite existing files. If the database already exists, verify its hash and reuse it. `refresh.py` otherwise downloads the base when it cannot find `data/base/xeol.db`, even if an archive is present locally.

## Preserve a complete rebuild handoff

A full refresh creates `release-evidence.tar.gz`. Restore and compare the selected release in a new directory using its retained source inputs:

```bash
XEOL_RELEASE="$(python -c 'import json; print(json.load(open("latest.json"))["release"])')"
XEOL_RESTORE_DIR="/tmp/xeol-restored-$(date -u +%Y-%m-%dT%H%M%SZ)"
python src/restore.py \
  --evidence "$XEOL_RELEASE/release-evidence.tar.gz" \
  --pointer latest.json \
  --out "$XEOL_RESTORE_DIR" --compare-to "$XEOL_RELEASE"
```

`restore.py` requires a trust anchor from outside the bundle, because hashes inside `build-context.json` only prove that the bundle agrees with itself:

| Option | Meaning |
| --- | --- |
| `--pointer PATH` | A trusted `latest.json`; its `release_evidence_sha256` is the expected archive hash |
| `--expected-evidence-sha256 HEX` | The archive's SHA-256, obtained from a trusted channel |
| `--insecure-unverified` | Local experiment only: skip the anchor. `restore-proof.json` records `trust.mode = "insecure-unverified"` |

Without one of these the command refuses to run. When both anchors are given they must agree. The archive hash is checked before anything is extracted.

The command then reads `build-context.json` from the verified archive and extracts only files it lists: `input_files`, plus `build-context.json` and `RESTORE.txt`, and from `source-code.tar.gz` exactly the `code_files`. Any other file, link, path escape or duplicate stops the restore. It verifies every listed hash and the July foundation, rebuilds and runs validation, then compares both databases and compressed artifacts. When present in the restored release or the reference, `package-evidence.db`, `package-evidence-inputs.tar.gz`, `mapping-evidence.db` and `mapping-evidence.json` are compared too, against the reference `summary.json` hashes.

The rebuild runs as `python -I` (no user site, `PYTHON*` variables or working directory on `sys.path`) with a minimal environment: `PATH`, `LANG`, `LC_ALL`, `TZ`, `TMPDIR` and `SOURCE_DATE_EPOCH` are passed through, `HOME` is set to `/dev/null`, and HTTP proxies point at a closed port. A small launcher puts only the verified `src/` tree on `sys.path`. Because `-I` ignores `PYTHONHASHSEED`, byte equality does not depend on it.

The destination must not exist. Use the recorded Python/SQLite runtime for a byte comparison. `restore-proof.json` records results and the trust anchor used; the restored code runs without a Git checkout or upstream scanner sources when the compatible retained binary is available. Blocking proxies is not OS-level network isolation, and the retained `bin/xeol` runs only after the archive hash matched the anchor. The anchor itself must come from a trusted source: a matching hash is not publisher authentication.

When the release retains `bin/xeol`, the evidence bundle must also retain `artifacts/scanner-audit-context.json` and its two reports; `release_evidence.py` stops if they are missing. A retained `artifacts/python-dependency-audit.json` must match `src/_vendor/VENDOR.json`, have no findings, and have a time-zone-aware `checked_at` no more than 7 days before the source snapshot's `source_generated_at`. Using the snapshot time keeps restore replays deterministic. `build-context.json` records each audit's status under `audits`.

Archived builders also run their recorded freshness checks. Expired source snapshots can therefore fail validation during historical replay. Their standalone build/package stages can still reconstruct bytes for independent hash comparison; this does not establish current support. Preserve the original validation alongside the reconstructed outputs.

Retain the following as one logically associated release set, even if large files are stored separately:

1. Exact Git commit or source archive, scanner patch, upstream scanner commit, Go version and dependency resolution.
2. Python version, SQLite version, OS/architecture, and relevant system tools such as `dpkg`.
3. Original verified base archive and its database/archive hashes.
4. Complete source snapshot including all raw responses, collection manifest and OSV ZIPs/manifests.
5. Compressed database artifacts, metadata, summaries, source exceptions, validation and scanner/query diagnostics.
6. Full backlog CSVs and machine-readable integrity checksums for the distributed files.

For a local source snapshot, a separate evidence archive can be made with:

```bash
XEOL_SNAPSHOT="$(python - <<'PY'
import json
from pathlib import Path
release = Path(json.loads(Path('latest.json').read_text())['release'])
print(json.loads((release / 'build-context.json').read_text())['source_snapshot'])
PY
)"
mkdir -p artifacts
tar -czf "artifacts/source-evidence-$XEOL_SNAPSHOT.tar.gz" \
  -C data "sources/$XEOL_SNAPSHOT"
```

Choose names matching the actual snapshot. The archive includes mutable third-party source bytes; review [redistribution terms](SHARING.md#data-attribution-and-redistribution) before public distribution. The base archive is separate, and the evidence archive alone cannot restore it.

## Reproducibility

The recorded build was run twice from the same source snapshot using `PYTHONHASHSEED=11` and `97` under Python 3.12.14 / SQLite 3.53.1. The compact/full database and both compressed output hashes matched. The [proof file](evidence/2026-11-13/reproducibility.json) records the four pairs; it is a dated result, not a general guarantee.

To compare your own pair, use new output directories and retain the same code/runtime/input bytes. Hash `knowledge.db`, `1/xeol.db`, `knowledge.db.gz`, and `xeol-db.tar.gz`. Build/report timestamps may differ in JSON summaries even when database artifacts match. Cross-SQLite-version byte equality is unproven; logical comparisons may be more appropriate after a runtime upgrade. Never copy the old proof onto a new release without matching its hashes.

## Xeol update listing and stock verification

To verify a freshly built release with the official Xeol v0.10.8 binary, run:

```bash
python scripts/check-xeol-compat.py --binary /path/to/official/xeol --release "$XEOL_RELEASE"
```

The check imports the archive with normal age and hash validation, scans a Syft SBOM, and exercises `db list`, `db check` and `db update` in isolated caches using a loopback listing. CI runs the same check on the packaged release.

To prepare an update feed, place the validated `xeol-db.tar.gz` at an immutable artifact URL under a server you control. Generate the stock listing for that exact URL:

```bash
python src/xeol_listing.py "$XEOL_RELEASE" \
  --archive-url 'https://example.org/xeol/releases/RELEASE_ID/xeol-db.tar.gz' \
  > "$XEOL_RELEASE/listing.json"
```

Replace the example URL with the actual artifact URL. The listing checksum covers the compressed archive. The archive's `metadata.json` checksum covers the extracted database. Serve `listing.json` at the URL you configure in `XEOL_DB_UPDATE_URL`, then use the stock commands:

```bash
export XEOL_DB_UPDATE_URL='https://example.org/xeol/listing.json'
xeol db list
xeol db check
xeol db update
```

Stock Xeol returns exit code 100 from `db check` when it finds a newer build. Its update decision uses the export timestamp. Builds from the same lifecycle snapshot share that timestamp, so reinstall a revised export of the same snapshot with `xeol db import`.

## GitHub Actions and hosting

Three workflows split work by cost and trust. Every action is pinned to a full commit SHA; Dependabot (`.github/dependabot.yml`) proposes monthly grouped updates. Workflows default to no token permissions and grant `contents: read` per job; checkouts do not persist credentials.

| Workflow | Trigger | What it does | Typical cost |
| --- | --- | --- | --- |
| [`checks.yml`](../.github/workflows/checks.yml) | Pull requests, pushes to `main`, manual | Python syntax, documentation links, `database/SHA256SUMS`, vendored-parser audit, unit tests | About 1 runner-minute |
| [`scanner.yml`](../.github/workflows/scanner.yml) | Changes to `scanner.patch` or the scanner scripts, weekly, manual | Builds and tests the patched scanner, runs `govulncheck` on source and binary | Go module and build caches keyed on the patch and build script |
| [`refresh.yml`](../.github/workflows/refresh.yml) | Manual only | Tests, scanner build and audit, network collection, build, validation including the stock Xeol v0.10.8 check, coverage delta, artifact upload; optional publish | Up to 90 minutes; one run at a time |

Superseded runs of `checks.yml` and `scanner.yml` on the same pull request are cancelled. Refreshes queue instead of cancelling because they share upstream rate limits.

### Refresh credentials

The build job receives the read-only workflow token as `GITHUB_TOKEN`. The collector sends it only to `api.github.com`, which raises the REST limit from 60 to 1,000 requests per hour; one refresh makes about 80 GitHub API requests. Set the optional repository secret `XEOL_CISCO_EOX_TOKEN` to collect Cisco EoX records. AWS service API evidence is not collected in CI because it requires cloud credentials; the public AWS calendar pages are collected instead.

### Publishing

Running the refresh with **Publish** selected adds a `publish` job after a passing build. That job alone has `contents: write`, `id-token: write` and `attestations: write`, and runs in the `release` environment. Configure required reviewers on that environment (**Settings → Environments → release**) so a person approves each publication after reviewing the validated build. The job:

1. downloads the validated build artifact;
2. writes `SHA256SUMS` for the scanner archive, knowledge database, evidence bundles, sidecar databases and manifests;
3. creates a [build provenance attestation](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations) for every asset;
4. creates GitHub Release `db-<source timestamp>` targeting the built commit, and refuses to overwrite an existing release.

Verify a download with `sha256sum --check SHA256SUMS` and `gh attestation verify xeol-db.tar.gz --repo glnewton/xeol-maintained`. Enable immutable releases in the repository settings so published assets cannot be replaced. The stock Xeol update listing described above can point at the release asset URL.

### Retention

The validated build artifact is kept for 30 days and failure diagnostics for 7 days. Published releases are the durable record; `release-evidence.tar.gz` holds the verified base archive, complete raw snapshot, exact source archive and runtime and input hashes, and `build-context.json` records the source revision. A dirty Git checkout is rejected for this handoff. Inspect a successful manual run before adding a `schedule` trigger to `refresh.yml`, and after enabling one verify actual execution and promotion. [XEOL-011](KNOWN_ISSUES.md#xeol-011-release-operation-and-evidence-retention) tracks the remaining operating decisions.
