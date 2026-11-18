# Build and release operations

Use a new source/output directory for each candidate and retain the last working release until its replacement has been reviewed. The pipeline's automated checks are a release gate, not proof that every catalog entry is correctly mapped. Read [known issues](KNOWN_ISSUES.md) before operating a public service from this database.

## Manual refresh

From the repository root:

```bash
python -m unittest discover -s tests -v
python scripts/check-docs.py
scripts/build-scanner.sh
python src/refresh.py
```

The refresh automatically writes a local `latest.json` after its checks pass. It does **not** wait for a separate human promotion step or upload a public release. If you want to review a candidate without changing your selected local pointer, first copy the pointer aside and restore it after the run, or invoke the individual build/package/verify stages below.

Keep source manifests, errors and validation together. `src/report.py` is an optional local report generator, not part of `refresh.py`. It uses the selected release, manifests and coverage; a code-only checkout needs a separately installed release. Reproducibility evidence is optional and must match all four current output files before the report claims byte equality. A missing or mismatched reproducibility proof is not a verified reproducible release.

## Build a candidate without advancing latest

Example using the retained current inputs and a new output inside this repository:

```bash
python src/build.py --base data/base/xeol.db \
  --sources data/sources/2026-11-15-r2 --out releases/review-candidate
python src/package_release.py releases/review-candidate
python src/verify.py --release releases/review-candidate \
  --base data/base/xeol.db --sources data/sources/2026-11-15-r2 \
  --scanner "$PWD/bin/xeol"
python src/backlog.py --base data/base/xeol.db \
  --source data/sources/2026-11-15-r2 --release releases/review-candidate
```

Build the scanner first; CLI validation uses the public fixture included in this project. These individual commands do not update `latest.json`. Packaging is a one-time stage; running it again against an already packaged release is rejected. A failed build or validation can leave a candidate directory for diagnosis. Review or remove that directory deliberately before trying a new name; do not turn off base/hash validation.

For a data-only investigation, omit `--scanner` from `verify.py`; the report explicitly records the skip. Full refresh requires a scanner unless `--data-only` is selected. A passing file without `checks.scanner_cases` did not run scanner integration checks. Do not publish that as a full scanner-validated release.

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

The validator checks preservation of original products/cycles/vulnerabilities and original PURL strings; reversible quarantine; active provenance; SQLite integrity and relationships; source-cycle agreement; hashes; conservative age; selected evidence volumes; the scoped queries recorded in validation.json; and, when enabled, 13 SBOM scanner cases, 13 corresponding PURL cases and policy/error/upload rejection checks. Dated expectations and numerical minima can require legitimate updates when policies or feeds change. Investigate and explain the source change rather than weakening checks to make a release pass.

## Promote or roll back a reviewed local release

The normal refresh writes the pointer for you. For a separately built candidate, this command validates the selected database/archive hashes and atomically changes the local pointer after requiring a passing validation file with scanner cases:

```bash
python - <<'PY'
import hashlib
import json
import pathlib

root = pathlib.Path.cwd()
release = root / 'releases/review-candidate'  # select a reviewed retained release
summary = json.loads((release / 'summary.json').read_text())
validation = json.loads((release / 'validation.json').read_text())
assert validation['passed'] and validation['checks'].get('scanner_cases') is True

def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

assert digest(release / '1/xeol.db') == summary['database_sha256']
assert digest(release / 'xeol-db.tar.gz') == summary['archive_sha256']
pointer = dict(release=str(release.relative_to(root)),
               database_sha256=summary['database_sha256'],
               archive_sha256=summary['archive_sha256'],
               source_generated_at=summary['source_generated_at'], validated=True)
temp = root / 'latest.json.tmp'
temp.write_text(json.dumps(pointer, indent=2))
temp.replace(root / 'latest.json')
PY
```

Rollback uses the same procedure with the previous retained release path. It changes only the local selection; already imported scanner caches must import that release's archive explicitly. A rollback can restore known behavior but cannot make expired source data current. The checks above bind the selected bytes to a stored validation result; they do not authenticate an untrusted publisher.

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

A full refresh now creates `release-evidence.tar.gz`. Restore and compare it in a new directory using the retained source inputs:

```bash
python src/restore.py \
  --evidence releases/maintained-2026-11-15/release-evidence.tar.gz \
  --out /tmp/xeol-restored \
  --compare-to releases/maintained-2026-11-15
```

The command verifies retained code/input hashes and the July foundation, rejects archive links/path escapes/duplicates, rebuilds and runs validation, then compares both databases and compressed artifacts. The destination must not exist. Use the recorded Python/SQLite runtime for a byte comparison. `restore-proof.json` records results; the restored code runs without a Git checkout or upstream scanner sources when the compatible retained binary is available. HTTP proxies are blocked during rebuilding; this is not OS-level network isolation. The archive and its expected checksum must come from a trusted source: self-contained hashes are not publisher authentication.

Retain the following as one logically associated release set, even if large files are stored separately:

1. Exact Git commit or source archive, scanner patch, upstream scanner commit, Go version and dependency resolution.
2. Python version, SQLite version, OS/architecture, and relevant system tools such as `dpkg`.
3. Original verified base archive and its database/archive hashes.
4. Complete source snapshot including all raw responses, collection manifest and OSV ZIPs/manifests.
5. Compressed database artifacts, metadata, summaries, source exceptions, validation and scanner/query diagnostics.
6. Full backlog CSVs and machine-readable integrity checksums for the distributed files.

For a local source snapshot, a separate evidence archive can be made with:

```bash
mkdir -p artifacts
tar -czf artifacts/source-evidence-2026-11-13.tar.gz \
  -C data sources/2026-11-13
```

Choose names matching the actual snapshot. The archive includes mutable third-party source bytes; review [redistribution terms](SHARING.md#data-attribution-and-redistribution) before public distribution. The base archive is separate, and the evidence archive alone cannot restore it.

## Reproducibility

The recorded build was run twice from the same source snapshot using `PYTHONHASHSEED=11` and `97` under Python 3.12.14 / SQLite 3.53.1. The compact/full database and both compressed output hashes matched. The [proof file](evidence/2026-11-13/reproducibility.json) records the four pairs; it is a dated result, not a general guarantee.

To compare your own pair, use new output directories and retain the same code/runtime/input bytes. Hash `knowledge.db`, `1/xeol.db`, `knowledge.db.gz`, and `xeol-db.tar.gz`. Build/report timestamps may differ in JSON summaries even when database artifacts match. Cross-SQLite-version byte equality is unproven; logical comparisons may be more appropriate after a runtime upgrade. Never copy the old proof onto a new release without matching its hashes.

## GitHub Actions and hosting

`.github/workflows/checks.yml` runs source-only checks on pushes and PRs. `.github/workflows/refresh.yml` is manual-only: after the code is hosted and Actions is enabled, select **Actions → Refresh maintained Xeol resources → Run workflow**. Creating the private repository does not enable recurring data collection. The [GitHub setup guide](SHARING.md#private-github-hosting) describes the first push.

The refresh job installs Python 3.12 and Go 1.27.4, builds the scanner, runs Python tests, and performs a network refresh with a 60-minute job timeout. It uploads selected outputs as a 90-day Actions artifact; it does not publish GitHub Releases, a database listing, or a signed update endpoint.

**Retention update:** full refresh now creates `release-evidence.tar.gz` containing the verified base archive, complete raw snapshot, exact source archive, runtime/input hashes and optional scanner. The workflow retains it with backlog CSVs and diagnostics. `build-context.json` records the source revision and runtime; a dirty Git checkout is rejected for this release handoff. Configure durable storage beyond Actions retention before relying on it as a permanent public release pipeline. [XEOL-011](KNOWN_ISSUES.md#xeol-011-release-operation-and-evidence-retention) remains open. Inspect a successful manual run and establish storage/retention before adding a `schedule` trigger. After enabling one, verify actual execution and promotion; a cron declaration alone is not an operating service.
