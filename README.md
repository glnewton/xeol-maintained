# Maintained Xeol

Maintained Xeol builds a Xeol-compatible end-of-life database from a verified historical foundation and public lifecycle, vendor, distributor and advisory sources. It provides a Python ETL pipeline, a query interface with source evidence and a maintained patch for the Xeol scanner.

The project is independently maintained and licensed under Apache-2.0. It is not affiliated with Xeol or HeroDevs.

## Download the built database

The December 4, 2026 Xeol v1 database is committed at `database/xeol.db`. Download or clone the repository and use the packaged archive with stock Xeol v0.10.8:

```bash
xeol db import ./database/xeol-db.tar.gz
xeol db status
```

The [December 4 build record](docs/sources/2026-12-04-r2/README.md) connects the exact input inventory, transformation code, output checksums and validation results.

## Check SBOM coverage

Compare one SBOM, several files, or a directory against the committed database. The report shows which component versions have lifecycle data and gives a reason for each gap.

```bash
python scripts/sbom-coverage.py examples/inventory.cdx.json
python scripts/sbom-coverage.py ./sboms --json > coverage-report.json
```

Supported inventories include CycloneDX JSON, SPDX 2.x JSON and Syft JSON. [Coverage criteria, report fields and CI usage](docs/SBOM_COVERAGE.md)

## Features

- Build a full SQLite evidence database and a compact schema-v1 scanner export.
- Assess project lifecycles, Package URLs (PURLs), supported CPE identities and software bills of materials (SBOMs).
- Retain source documents, hashes, provenance, validation results and rebuild evidence.
- Evaluate supported advisory ranges, distributor package relationships, vendor support phases and Ubuntu OVAL conditions with explicit context.
- Report unresolved identity and applicability as `unknown`, with coverage and research queues for further work.

## Data sources

The July 2026 database provides the historical foundation. Current inputs include endoflife.date lifecycle policies, publisher support schedules, Debian and Canonical distribution records, eight OSV advisory feeds, package registries and repository evidence. deps.dev provides package version histories. OpenSSF Scorecard provides security checks for specific repository commits.

The December 4 build records 1,082 requests in the main source manifest and 18 in the mapping manifest. The main manifest includes 401 package evidence requests for 165 packages and 182 repositories, including GitHub lookups and retries. Query the supplement directly after cloning the repository. [Source catalog](docs/DATA_SOURCES.md) · [Scanner build inventory](docs/sources/2026-12-04-r2/README.md) · [Package evidence and offline rebuild](docs/PACKAGE_EVIDENCE.md)

The repository includes the December 4 lifecycle API response, the scanner database, and the complete inputs and output for the package evidence supplement. Reproducing the full scanner build also requires its raw source snapshot and foundation archive. [Source availability and retention](docs/DATA_SOURCES.md#source-availability-and-retention)

The [July lifecycle review](docs/evidence/2026-12-04-july/README.md) traces 4,984 original cycle rows to publisher statements. It identifies confirmed dates, changes, month-only evidence, conflicts and missing citations.

## Mapping evidence for unresolved policies

The refresh collects AWS service support calendars, Repology distribution packages, NIST CPE Dictionary records, Cisco release milestones and Apple hardware-service classifications. The standalone SQLite output supports policy-by-policy review. [Source inventory, build and query guide](docs/MAPPING_EVIDENCE.md)

This product uses the NVD API but is not endorsed or certified by the NVD.

## Quick start

Use Python 3.12, Git and Linux `dpkg` for the contributor checks. No additional Python package installation is required.

```bash
git clone https://github.com/glnewton/xeol-maintained.git
cd xeol-maintained
python -m unittest discover -s tests -v
python scripts/check-docs.py
python src/query.py --help
```

These checks run without downloading a database. See [Getting started](docs/GETTING_STARTED.md) to install a supplied release, query data or use the scanner.

## Build the database

The [database build guide](docs/BUILD_DATABASE.md) covers prerequisites, commands, expected outputs, verification and troubleshooting. The [ETL reference](docs/ETL.md) explains each processing stage and its data contract.

With the required tools installed and a clean checkout:

```bash
scripts/build-scanner.sh
python src/refresh.py
```

The default pipeline verifies the historical base, collects current public resources, transforms and loads a new candidate, packages both databases, validates the release and retains rebuild evidence. A passing run atomically selects the release in local `latest.json`.

| Output | Use |
| --- | --- |
| `knowledge.db` / `knowledge.db.gz` | Full evidence database for Python queries and analysis |
| `package-evidence.db` | Offline deps.dev version and Scorecard repository lookups |
| `xeol-db.tar.gz` | Original Xeol v1 SQLite schema and metadata for stock Xeol import or update |
| Source manifests and `release-evidence.tar.gz` | Input identity, provenance and reproduction |
| Validation, coverage and work queues | Release checks, measured scope and remaining work |

Local builds write to `releases/`. Full database refreshes in GitHub Actions are manual-only.

## Query a built release

```bash
XEOL_RELEASE="$(python -c 'import json; print(json.load(open("latest.json"))["release"])')"
python src/query.py --db "$XEOL_RELEASE/knowledge.db" \
  package 'pkg:pypi/django@4.2.0'
```

Results include the lifecycle state, source age, scope and supporting evidence. Read [result semantics and exit codes](docs/GETTING_STARTED.md#interpret-results-and-exit-codes) before using a result as an automated policy decision.

## Documentation

| Guide | Purpose |
| --- | --- |
| [Getting started](docs/GETTING_STARTED.md) | Install a release, query packages and SBOMs, use the scanner |
| [Build the database](docs/BUILD_DATABASE.md) | Follow the complete build and verification procedure |
| [ETL pipeline](docs/ETL.md) | Understand extraction, transformation, loading and release selection |
| [Architecture](docs/ARCHITECTURE.md) and [data model](docs/DATA_MODEL.md) | Navigate modules, tables and design decisions |
| [Data sources](docs/DATA_SOURCES.md) and [identity mappings](docs/IDENTITY_MAPPINGS.md) | Add evidence sources and verified artifact relationships |
| [Applicability](docs/APPLICABILITY.md) | Evaluate versions, distributor context, vendor phases and host conditions |
| [Coverage goals](docs/COVERAGE_GOALS.md) and [known issues](docs/KNOWN_ISSUES.md) | Understand measurements, limitations and acceptance criteria |
| [Operations](docs/OPERATIONS.md) and [distribution](docs/SHARING.md) | Review candidates, restore releases and retain artifacts |
| [Scanner security](docs/SCANNER_SECURITY.md) | Review build pins, audit scope and dependency limitations |
| [Examples](examples/README.md) | Use small package and SBOM inputs |

## Project status and coverage

The foundation is the verified July 23, 2026 mirror. Its packaging date does not establish the age of each underlying record. The September 2 database remains unrecovered. New policies and evidence retain their own source times; historical records remain historical.

The [November 17, 2026 evaluation](docs/evidence/2026-11-17/README.md) provides this coverage comparison:

| Measurement | Baseline | Evaluated release |
| --- | --- | --- |
| Products with PURLs and lifecycle cycles | 81 in the July foundation | 222 |
| Policies with a PURL or accepted CPE identity, same 489-policy cohort | 368 in November 15 r2 | 380 |
| Mapped policies with a matching source-reported latest-version example | 336 in November 15 r2 | 348 |

These are identity and version-routing measurements. Installed-package applicability can require additional artifact, edition, distributor or host evidence. The [coverage guide](docs/COVERAGE_GOALS.md) defines the denominators; the [known-issues register](docs/KNOWN_ISSUES.md) tracks remaining work.

Dated records are retained for [November 13](docs/evidence/2026-11-13/README.md), [November 14](docs/evidence/2026-11-14/README.md), [November 15](docs/evidence/2026-11-15/README.md) and [November 15 r2](docs/evidence/2026-11-15-r2/README.md). They document those evaluations rather than the current state of upstream sources.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, evidence requirements and pull-request validation. Contributions are welcome in source integration, identity mappings, evaluation, reproducibility and documentation.

## License

Repository code and `scanner.patch` are licensed under [Apache-2.0](LICENSE). The scanner patch targets upstream Xeol v0.10.8 at commit `ff0412908debe70980a59dd89faf86c9d403b6c8`. Attribution and retained third-party notices are listed in [NOTICE.txt](NOTICE.txt).

Datasets and source documents retain their publishers' terms. See [data attribution and redistribution](docs/SHARING.md#data-attribution-and-redistribution) for the terms review and distribution requirements.
