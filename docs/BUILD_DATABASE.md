# Build the database

This guide builds a new release from the verified historical foundation and current public sources. The result includes a full evidence database, a compact scanner database and the manifests and validation needed to review them.

For the purpose and data contract of each stage, read the [ETL pipeline](ETL.md). To use an existing release, follow [Getting started](GETTING_STARTED.md).

## Required source inputs

The foundation database alone is insufficient for a maintained build. The pipeline also needs the lifecycle catalog and policy documents, publisher exports, Debian indexes and support rules, Canonical OVAL graphs, all eight OSV feeds, selected package-registry metadata and reviewed artifact-identity proofs.

The [source catalog](DATA_SOURCES.md) identifies the configured endpoints and their roles. The [complete November 17 inventory](sources/2026-11-17/README.md) records every actual request for that release, including the foundation, successful downloads, failures and exact hashes.

A fresh `refresh.py` run collects these additional inputs automatically. A retained-input rebuild requires the complete source snapshot and foundation archive. Raw sources are distributed separately from Git in `release-evidence.tar.gz`; [source availability and retention](DATA_SOURCES.md#source-availability-and-retention) describes the storage layout and current download availability.

## Prerequisites

Run the commands from a Linux shell with Bash. The recorded builds use the following tools:

| Requirement | Version or scope |
| --- | --- |
| Python | 3.12; no additional Python packages are required |
| Git | Required for the checkout and pinned scanner source |
| Go | 1.27.4 is the tested scanner toolchain |
| `dpkg` | Required for Debian/Ubuntu version comparisons and their validation cases |
| Network access | Public policy sources, registries, OSV feeds, GitHub and Go module downloads |
| Disk space | At least 6 GiB free for a fresh build; allow more for compiler caches, retained releases and restore comparisons |

Install the tools before continuing. Go installation instructions are available from [the Go project](https://go.dev/doc/install). Docker and a HeroDevs account are not required for the database build.

Byte-for-byte comparisons require the recorded runtime as well as the same inputs. The recorded November builds used Python 3.12.14 and SQLite 3.53.1; see the selected release's `build-context.json` for exact details.

## 1. Clone the repository

```bash
git clone https://github.com/glnewton/xeol-maintained.git
cd xeol-maintained
```

If you only need to run the scanner, use the [prebuilt database](sources/2026-12-02/README.md#use-the-committed-output). The [distribution guide](SHARING.md) also describes source archives and Git bundles.

If the tested Go compiler is installed outside `PATH`, set `GO_BIN` to its executable, for example `export GO_BIN=/absolute/path/to/go/bin/go`. The scanner script uses that executable; it does not install Go.

Confirm the selected tools and available disk space:

```bash
python --version
"${GO_BIN:-go}" version
git --version
dpkg --version
df -h .
```

## 2. Run the contributor checks

```bash
python -m unittest discover -s tests -v
python scripts/check-docs.py
python -m compileall -q src scripts tests
git status --porcelain
```

The tests, link checker and syntax check must succeed. The last command must produce no tracked or untracked changes. Commit intended source changes before building: the evidence stage archives the committed source and rejects a dirty checkout. Ignored data, scanner and compiler outputs do not make the checkout dirty.

These checks require no downloaded dataset. A successful result confirms the source checkout is ready for the data build.

## 3. Build the maintained scanner

```bash
scripts/build-scanner.sh
```

The script checks out upstream Xeol commit `ff0412908debe70980a59dd89faf86c9d403b6c8`, applies `scanner.patch`, runs the configured Go checks and builds `bin/xeol`. The upstream source is stored in ignored `scanner/`.

Expected result: `bin/xeol` exists and the script exits successfully. Existing scanner sources must match the pinned commit and complete patch. Review any source mismatch before rerunning.

For a build without a scanner, use the explicit [data-only option](#data-only-validation) below.

## 4. Run the complete ETL pipeline

```bash
python src/refresh.py
```

This is the recommended entry point. It performs the following steps:

1. Verify or download the pinned historical base.
2. Collect a complete source snapshot and record original files, hashes and retrieval results.
3. Parse the sources, verify artifact identities and load a new database candidate.
4. Package the full evidence database and compact scanner database.
5. Run the release gates and scanner integration checks.
6. Write coverage, backlogs and the complete rebuild-evidence archive.
7. Update local `latest.json` after successful validation and evidence retention.

The default snapshot path is `data/sources/<UTC timestamp>/`; the default release path is `releases/<UTC timestamp>/`. The command prints a JSON release pointer on success. Collection time depends on network conditions and upstream feed sizes.

An explicit output path is also supported:

```bash
XEOL_BUILD_ID="$(date -u +%Y-%m-%dT%H%M%SZ)"
python src/refresh.py --out "releases/$XEOL_BUILD_ID"
```

Choose one of these refresh commands for each build. The output directory must not already exist and must be inside the project root. A failure leaves the previous local release pointer selected; retain the failed candidate and manifests while investigating.

## 5. Review validation and verify output hashes

Run this after the default full build:

```bash
python - <<'PY'
import hashlib
import json
from pathlib import Path

pointer = json.loads(Path('latest.json').read_text())
release = Path(pointer['release'])
summary = json.loads((release / 'summary.json').read_text())
validation = json.loads((release / 'validation.json').read_text())

assert pointer['validated'] is True
assert validation['passed'] is True
assert validation['validation_level'] == 'data-and-scanner'
assert validation['scanner_validation']['status'] == 'passed'

outputs = {
    'knowledge.db': 'knowledge_database_sha256',
    '1/xeol.db': 'database_sha256',
    'knowledge.db.gz': 'knowledge_compressed_sha256',
    'xeol-db.tar.gz': 'archive_sha256',
}
if 'package_evidence_sha256' in summary:
    outputs['package-evidence.db'] = 'package_evidence_sha256'
    outputs['package-evidence-inputs.tar.gz'] = 'package_evidence_inputs_sha256'
for filename, field in outputs.items():
    with (release / filename).open('rb') as stream:
        actual = hashlib.file_digest(stream, 'sha256').hexdigest()
    assert actual == summary[field], f'Hash mismatch: {filename}'
    print(f'OK {filename}')

with (release / 'release-evidence.tar.gz').open('rb') as stream:
    evidence_hash = hashlib.file_digest(stream, 'sha256').hexdigest()
assert evidence_hash == pointer['release_evidence_sha256']
assert summary['database_sha256'] == pointer['database_sha256']
assert summary['archive_sha256'] == pointer['archive_sha256']
print('Release:', release)
print('Validation:', validation['validation_level'])
print('Lifecycle source generated:', summary['source_generated_at'])
PY
```

Expected result: four `OK` lines, the selected release path and `data-and-scanner` validation. The script also verifies the retained evidence archive. For an intentional data-only build, inspect its recorded validation level and scanner status instead of asserting full scanner validation.

Review `source-exceptions.json`, `review-actions.csv`, `policy-coverage.json` and `mapping-workqueue.csv`. A passing release can retain optional source failures and unresolved mappings; these remain part of the release's documented scope.

Checksums verify consistency with the local recorded hashes. They do not authenticate the publisher of an externally supplied release.

## 6. Query the full database

Select the release from the local pointer:

```bash
XEOL_RELEASE="$(python -c 'import json; print(json.load(open("latest.json"))["release"])')"
python src/query.py --db "$XEOL_RELEASE/knowledge.db" \
  package 'pkg:pypi/django@4.2.0'
```

The command returns JSON containing the lifecycle state, identity, source age and available evidence. A result may be `eol`, `supported` or `unknown`; a completed build does not imply every artifact can be classified.

Use `knowledge.db` for the Python query tool. Import `xeol-db.tar.gz` when using the maintained scanner; see [Build and use the patched scanner](GETTING_STARTED.md#build-and-use-the-patched-scanner) for cache and age settings.

## 7. Retain the release artifacts

Keep these files together as one release set:

| Artifact | Purpose |
| --- | --- |
| `knowledge.db.gz` | Compressed full evidence database |
| `xeol-db.tar.gz` | Scanner import archive |
| `summary.json`, `validation.json`, `validation/` | Output hashes, validation scope and diagnostics |
| `sources-manifest.json`, `osv-manifest.json`, `source-exceptions.json` | Source identity, coverage and collection exceptions |
| `policy-coverage.*`, `mapping-workqueue.*`, backlog and review CSVs | Measured coverage and outstanding work |
| `build-context.json`, `source-code.tar.gz` | Exact builder code, runtime and input identities |
| `release-evidence.tar.gz`, `evidence-manifest.json`, `RESTORE.txt` | Retained inputs, integrity information and rebuild instructions |
| Complete `data/sources/<snapshot>/` content, also inside the evidence archive | All successful raw responses and the collection, OSV and registry-identity metadata |

Git tracks the reviewed scanner output under `database/`. Working `data/`, `releases/`, compiled binaries and other source downloads are ignored. See [release distribution](SHARING.md#data-handoff) for handoff contents and [operations](OPERATIONS.md#preserve-a-complete-rebuild-handoff) for restoration.

Retain all three snapshot metadata files: `manifest.json`, `osv-manifest.json` and `registry-identities.json`. The source/evidence bundle must contain every file used by the build; a list of URLs or an exported database alone cannot reproduce the recorded release.

## Optional build modes

### Build the package evidence database independently

The deps.dev and Scorecard inputs and their finished SQLite database are included in the repository. The package evidence guide covers both byte-for-byte replay with the recorded runtime and fresh API collection. [Package evidence build commands](PACKAGE_EVIDENCE.md#rebuild-just-these-sources)

### Data-only validation

```bash
python src/refresh.py --data-only
```

This permits a build when `bin/xeol` is absent. If the binary exists, the validator still runs it. Without a scanner, `validation.json` records `validation_level: data-only` and `scanner_validation.status: skipped`. This result does not establish scanner compatibility.

### Reuse a complete source snapshot

To select the source snapshot associated with the current release:

```bash
XEOL_SNAPSHOT="$(python - <<'PY'
import json
from pathlib import Path
release = Path(json.loads(Path('latest.json').read_text())['release'])
print(json.loads((release / 'build-context.json').read_text())['source_snapshot'])
PY
)"
XEOL_BUILD_ID="$(date -u +%Y-%m-%dT%H%M%SZ)"
python src/refresh.py --sources "data/sources/$XEOL_SNAPSHOT" \
  --out "releases/rebuild-$XEOL_BUILD_ID"
```

This skips live source collection. For execution without source downloads, the complete snapshot, verified `data/base/xeol.db`, original `data/base/baseline.tar.gz` and built scanner must already be present. If the base database is absent, the orchestrator attempts to download it.

Historical snapshots can fail current freshness gates. Use the archived builder and recorded runtime for historical reproduction, and keep byte reconstruction separate from current support assessment. See [reproducibility](OPERATIONS.md#reproducibility).

### Review a candidate before promotion

The default refresh automatically selects a passing local release. To inspect a candidate before changing `latest.json`, run the individual build, package, verify and backlog stages in [Build a candidate without advancing latest](OPERATIONS.md#build-a-candidate-without-advancing-latest).

### Run the hosted workflow

In GitHub, open **Actions → Refresh maintained Xeol resources → Run workflow**. The workflow builds and audits the scanner, runs the data pipeline including the stock Xeol v0.10.8 check, and retains its artifacts for 30 days. Select **Publish** to create an attested GitHub Release from the validated build after the `release` environment approves it. See [GitHub Actions and hosting](OPERATIONS.md#github-actions-and-hosting).

## Troubleshooting

| Symptom | Resolution |
| --- | --- |
| `Build bin/xeol first` | Complete step 3 or select the intentional data-only mode |
| `release already exists` | Choose a new output path; existing releases are preserved |
| `release output must be inside the project root` | Use an output under the checkout's `releases/` directory |
| `base changed` or `unexpected base database hash` | Verify the pinned foundation and recover the expected bytes |
| `source hash mismatch` | Restore the exact retained input or collect a complete new snapshot |
| `required source unavailable` | Inspect the named manifest entry and resolve the source failure |
| Evidence stage rejects a dirty checkout | Commit intended code/docs changes before rerunning with a new output |
| Retained scanner or Python audit does not match | Regenerate the relevant audit for the selected code and binary |
| Validation fails or old sources return `unknown` | Inspect validation diagnostics and source age; refresh sources for a current assessment |

Do not disable hash, identity or validation checks to make a candidate pass. See [known issues](KNOWN_ISSUES.md) for documented source and applicability limits.
