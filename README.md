# Maintained Xeol

Build and investigate a Xeol-compatible end-of-life database from a verified historical snapshot and current public sources. This repository contains an independent Python builder, an evidence query tool, and a patch for the original Xeol scanner.

**Status: community reconstruction, with mixed-age data and incomplete coverage.** The foundation is the recovered July 23, 2026 mirror. The September 2 database has **not** been recovered. July 23 is the mirror's packaging date, not proof that its contents were current that day. This project is independent of Xeol and HeroDevs; it is not their original production database builder.

The latest [November 17 results](docs/evidence/2026-11-17/README.md) report **222 products with package identifiers and lifecycle cycles**, versus **81 in the recovered July database**. Within the same 489-policy catalog, identifier coverage is **380 versus 368** in the prior build; 348 policies have at least one matching source-reported latest-version example. There are **109 unmapped policies**, plus separate version/context limits. **83 Python tests, 30 release gates and 52 scoped queries pass.**

## Start here

[Coverage goals and fixed-cohort comparisons](docs/COVERAGE_GOALS.md) distinguish the original July baseline, upstream identifier additions, reviewed source/package mappings and unresolved version/context requirements.

| Goal | Guide |
| --- | --- |
| Review or contribute code without downloading data | [Contributor quick start](CONTRIBUTING.md#quick-start) |
| Query a release, build the scanner, or rebuild data | [Getting started](docs/GETTING_STARTED.md) |
| Understand unresolved discrepancies | [Known issues and acceptance criteria](docs/KNOWN_ISSUES.md) |
| Compare the maintained data with the recovered July database | [Measured database and scanner comparison](docs/COMPARISON.md) |
| See current gap-closing work | [Latest mapping, version and evidence results](docs/evidence/2026-11-17/README.md) |
| Evaluate native advisory ranges, host OVAL, vendor phases and explicit Go statuses | [Applicability and policy assessment](docs/APPLICABILITY.md) |
| Understand the pipeline and matching rules | [Architecture](docs/ARCHITECTURE.md), [data model](docs/DATA_MODEL.md) |
| Try small public inputs | [Examples](examples/README.md) |
| Add a source or verify an artifact mapping | [Sources and evidence requirements](docs/DATA_SOURCES.md) |
| Refresh, validate, preserve evidence, or roll back | [Operations](docs/OPERATIONS.md) |
| Share the code or prepare a data release | [Sharing and releases](docs/SHARING.md) |
| Inspect the measured baseline and checksums | [November 13 evidence snapshot](docs/evidence/2026-11-13/README.md) |
| Inspect the November 14 hardened snapshot | [November 14 evidence snapshot](docs/evidence/2026-11-14/README.md) |
| Inspect native applicability, current data and reader proofs | [November 15 evidence snapshot](docs/evidence/2026-11-15/README.md) |
| Review the current cohort, work queue and reproduction proof | [November 17 evidence snapshot](docs/evidence/2026-11-17/README.md) |

Run these commands from the repository root with Python 3.12:

```bash
python -m unittest discover -s tests -v
python scripts/check-docs.py
python src/query.py --help
```

These commands require no dataset, network access, or third-party Python packages. For data queries, obtain a data bundle separately or follow the [full rebuild instructions](docs/GETTING_STARTED.md#fetch-and-build-current-data). The code archive deliberately excludes databases, downloaded sources, compilers, and binaries.

The collaboration repository is **private**: [glnewton/xeol-maintained](https://github.com/glnewton/xeol-maintained). See [private GitHub hosting](docs/SHARING.md#private-github-hosting) for access and contribution instructions. Source checks run on pushes and pull requests; full data refreshes require a manual workflow run.

## What is built

The pipeline keeps the recovered base unchanged, overlays current project policies through verified package identities, and retains evidence for vendor support, distributor context, advisories, and registry signals. Questionable historical mappings are withheld reversibly rather than assigned guessed support dates.

| Artifact | Purpose |
| --- | --- |
| `xeol-db.tar.gz` containing `xeol.db` and `metadata.json` | Compact schema-v1 database for the patched Xeol scanner |
| `knowledge.db` / `knowledge.db.gz` | Full SQLite evidence database for `src/query.py` and research |
| Source snapshot and manifests | Original downloaded inputs, retrieval times, hashes, and failures needed for review and rebuilding |
| Validation, summaries, and backlog CSVs | What was checked, what changed, and what remains unresolved |

The compact database omits large advisory, vendor, registry, and distributor tables. **Use `knowledge.db` with the Python query tool.**

Example, after installing a release as described in the getting-started guide:

```bash
python src/query.py --db releases/maintained-2026-11-15/knowledge.db \
  package 'pkg:pypi/django@4.2.0'

python src/query.py --db releases/maintained-2026-11-15/knowledge.db \
  sbom examples/inventory.cdx.json --strict-unknown
```

Inspect the JSON result's status, coverage, source, timestamp, and scope. `unknown` is a useful result: it means the available evidence does not justify a support conclusion. See [query behavior and exit codes](docs/GETTING_STARTED.md#interpret-results-and-exit-codes).

## Measured state, November 13, 2026

The validated snapshot adds **489 current project policies**, **4,263 vendor resource rows**, and **19,988 package-linked advisory records**. It withholds **156 historical mapping rows** and records **18 source exceptions**. These are different measurements; they must not be added together or described as complete package coverage.

The resource backlog includes **83,599 historical entries with no established lifecycle policy**. Even the original 90,823-product catalog had only 81 products with both PURLs and release cycles. Raw database row counts substantially overstate useful scanning coverage. The dated [evidence snapshot](docs/evidence/2026-11-13/README.md) explains the denominators and retains machine-readable results.

The November 13 verification passed eight Python tests, targeted Go packages, 13 scanner cases, and 11 scoped query cases. Two builds from the same retained inputs and runtime produced identical database and compressed-artifact hashes. This does not establish complete correctness or reproducibility across different Python/SQLite versions.

## Limits contributors should know

- Historical data remains historical. The scanner's global database age is deliberately conservative; currentness is tracked by source and record.
- Package identity, upstream lifecycle, distributor support, vendor edition, registry deprecation, and vulnerability applicability are separate questions.
- Native OSV/Git and retained Ubuntu OVAL conditions can be evaluated with their required context. Unsupported evidence remains unknown; legacy vulnerability counts remain historical.
- The maintained engines share a conservative version-selection contract; a scanner report with no finding still does not establish support.
- Direct PURL-file scans are fixed in the November 14 scanner patch, with regression checks and explicit rejection of package-only uploads.
- The data-refresh workflow is manual-only. Repository hosting does not configure scheduled refreshes or a public database download service.

See the [issue register](docs/KNOWN_ISSUES.md) for evidence, priorities, and completion criteria. Contributions that close one well-defined gap are welcome; [CONTRIBUTING.md](CONTRIBUTING.md) explains how to make them reviewable.

The [November 14 update](docs/RESEARCH_PROGRESS.md) adds CPE-only policy queries, malformed/conflicting SBOM handling, five-day freshness checks, OSV SEMVER evaluation, bounded retries, five publisher policy alternatives and an automated evidence restore command. There are **29 Python tests**, and the full Go suite passes, including eight image fixtures. The scanner now uses Syft 1.57.1 and SHA-verified Go 1.27.4. Source and binary vulnerability audits report zero findings; the [security report](docs/SCANNER_SECURITY.md) explains the advisory snapshot and local ar backport limitation. The dated November 13 measurements above remain the original baseline.

The earlier November 15 implementation adds [native OSV ordering/finite limits and optional offline Git ancestry, full retained Ubuntu OVAL graphs, vendor phase/entitlement checks and Go `assess`](docs/APPLICABILITY.md). Its **59 Python tests**, 1,010 Maven/NuGet comparison vectors and parser examples pass. On the retained November 14 advisory payloads, event evaluation covers **39,895 of 41,270 ranges (96.7%)**, versus 11,051 declared SEMVER ranges previously. This is evaluation coverage, not a count of vulnerable installed packages. Debian binary/source transfer now requires exact version/architecture evidence and retains binNMU source versions. The Python runtime needs no package installation; the licensed version parsers are pinned under `src/_vendor`. Debian/Ubuntu comparisons and their semantic tests use system `dpkg`.

The [reviewed artifact mapping workflow](docs/IDENTITY_MAPPINGS.md) adds publisher-verified coordinates for ten previously unmapped policies, literal Erlang/Joomla CPE handling, Go module-major safeguards and generated coverage for every policy. The dbt product/PyPI lineage discrepancy remains withheld pending evidence. Full refreshes collect these additional required inputs; older releases retain their exact archived builders.

## License and attribution

Repository code and the scanner patch are provided under [Apache-2.0](LICENSE). The scanner patch targets upstream Xeol commit `ff0412908debe70980a59dd89faf86c9d403b6c8` (v0.10.8). See [NOTICE.txt](NOTICE.txt) for attribution. Third-party databases, feeds, and documents retain their publishers' terms; the code license does not relicense those materials. [Sharing guidance](docs/SHARING.md#data-attribution-and-redistribution) explains the remaining redistribution work.
