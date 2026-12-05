# ETL pipeline

The extract, transform and load (ETL) pipeline builds a new database from a verified historical Xeol database and retained public-source snapshots. Each release includes the database outputs, input manifests, validation results and evidence needed to investigate or reproduce the build.

Use [Build the database](BUILD_DATABASE.md) for executable instructions. This document explains what each stage does and how data moves through the system.

## Pipeline overview

[`src/refresh.py`](../src/refresh.py) orchestrates the complete pipeline:

```mermaid
flowchart TD
    B[Verify historical foundation] --> T[Transform and load a new SQLite candidate]
    E[Extract public resources] --> S[Retain raw files and manifests]
    S --> T
    T --> K[Full knowledge database]
    K --> X[Compact scanner database]
    K --> V[Validate preservation, evidence and behavior]
    X --> V
    V --> R[Write backlogs and retain rebuild evidence]
    R --> G{Validation passed and evidence retained?}
    G -->|Yes| P[Atomically update local latest.json]
    G -->|No| F[Keep previous latest.json]
```

The default command collects new inputs and runs all stages. Supplying `--sources` reuses an existing complete snapshot. The lower-level build, package and validation commands support candidate review without changing the selected release.

## 1. Verify the historical foundation

The pipeline uses the July 23, 2026 mirror recorded in [`historical-target.json`](../historical-target.json). The foundation establishes the original product catalog, lifecycle rows, package identifiers and historical vulnerability records.

`refresh.baseline()` checks `data/base/xeol.db` against the pinned database hash. If that file is absent, it downloads the pinned archive, verifies the archive hash and restores the named database and metadata files. The original archive is retained as `data/base/baseline.tar.gz` for release evidence.

The foundation is immutable. Transformations operate on a copy in a new candidate directory. The mirror's packaging date does not establish when each underlying record was last updated. The separate September 2 database fingerprint remains unrecovered; it is not the input to this pipeline.

## 2. Extract and retain source resources

Collection writes a new snapshot under `data/sources/<UTC timestamp>/`. Original response bytes are preserved before parsing.

| Source family | Extracted material | Purpose |
| --- | --- | --- |
| endoflife.date | Product catalog, release cycles, identifiers and policy links | Upstream project lifecycle policies |
| Publisher policy sources | Microsoft workbook, Adobe and Broadcom tables, Red Hat streams, .NET metadata and project policies | Product- and phase-specific lifecycle evidence |
| Debian | Security Tracker, Bookworm/Trixie package indexes and support rules | Distributor security state and exact binary/source relationships |
| Canonical | Jammy/Noble OVAL definitions and evaluation graphs | Host-aware vulnerability evaluation |
| OSV | PyPI, npm, Maven, Go, crates.io, NuGet, RubyGems and Packagist bulk feeds | Advisory records and affected-version ranges |
| Registries and project repositories | Selected package metadata, repository identities and release-tag proofs | Artifact identity and publication/deprecation signals |

The [source catalog](DATA_SOURCES.md) lists configured endpoints and selection rules. The [complete November 17 inventory](sources/2026-11-17/README.md) records all actual requests, including failed attempts, exact URLs, hashes and local/archive paths. It covers the additional inputs as well as the separate historical foundation.

[`src/collect.py`](../src/collect.py) collects the lifecycle catalog, linked policies and reviewed identity proofs. The orchestrator adds publisher exports, distributor resources, eight OSV feeds, selected registry observations, deps.dev version histories and OpenSSF Scorecard reports. The package evidence collector retains each HTTP attempt in the source inventory. [Package evidence ETL and offline replay](PACKAGE_EVIDENCE.md)

The collector uses six workers, a maximum of two requests per host, 35-second request timeouts and bounded response sizes. Transient errors receive bounded retries; long `Retry-After` responses are retained as deferred failures. These limits protect collection from unbounded downloads and stalled endpoints.

Each `manifest.json` entry records the resource name, URL, retrieval time and result. Successful downloads include a local file path, byte count and SHA-256. Failed requests retain error details. `osv-manifest.json` separately records advisory feed coverage. Collection does not convert an unavailable policy into an inferred support date.

`registry-identities.json` records the package identity associated with each registry request filename. All three metadata files and the successful response files belong to the retained source snapshot. Git includes selected dated metadata inventories; the raw responses are supplied in the separate rebuild-evidence archive.

The build's required-source checks, reviewed identity rules and validation gates determine whether a snapshot is sufficient. A collection manifest's `required` flag is not the complete release policy. See [source configuration and manifests](DATA_SOURCES.md#collection-and-manifests).

## 3. Validate and transform the inputs

[`src/build.py`](../src/build.py) verifies the foundation hash and the hashes of retained source files before creating the candidate. It rejects missing required sources, incompatible lifecycle schemas, duplicate release cycles and invalid `releaseDate` and `eolFrom` values; other lifecycle dates are stored as published and evaluated at query time, where a malformed date yields unknown. When source policies claim the same unreviewed PURL, the builder records the conflict and withholds the identifier. The scanner `purls` table holds each current identity twice when spellings differ: the canonical key, and the spelling stock Xeol looks up (Syft's PURL text before `@version`, e.g. `pkg:npm/%40scope/name`, Go module paths with literal slashes, publisher letter case). Identities with qualifiers or subpaths cannot be matched by stock Xeol and remain query-only evidence. Duplicate `(purl, product)` rows are removed. Legacy products link to current projects only through their own CPE rows or a coordinate in the ecosystem their registry permalink establishes; `owner/repository` component names keep the case-insensitive GitHub bridge. A conflict involving a reviewed mapping stops the build for review.

Transformation preserves the meaning and scope of each source:

1. Parse project policies and preserve their original release-cycle labels, date values and explicit EOL states.
2. Normalize package identities using ecosystem-specific rules. A Package URL (PURL) identifies a package or source coordinate; a Common Platform Enumeration (CPE) identifies a product using structured vendor/product fields.
3. Apply reviewed artifact mappings only when the retained publisher or repository evidence establishes the relationship.
4. Import vendor support phases, distributor relationships, advisory ranges, registry observations and OVAL graphs into their respective evidence tables.
5. Record source URLs, source times, original payloads and row provenance so a result can be traced to its inputs.

Name similarity can produce a research candidate. It does not establish that a lifecycle policy applies to a package, container image, product edition or distributor build. Similarly, registry deprecation and vulnerability records do not independently establish an EOL date.

The [identity mapping guide](IDENTITY_MAPPINGS.md) defines the evidence contract for new mappings. The [applicability guide](APPLICABILITY.md) describes version, distributor, host and entitlement evaluation.

## 4. Load a new database candidate

The builder copies the foundation into a temporary SQLite database, adds the evidence schema and applies the verified overlays. Original product, cycle and historical vulnerability rows remain available. Original PURL strings remain active or are retained with their original rows in reversible quarantine.

Historical relationships that fail the current identity checks are withheld from active matching and recorded with their reasons. Verified relationships may be reassigned to current project identities while preserving their provenance.

The builder checks database integrity and product relationships, writes coverage and review outputs, then moves the completed build directory into the requested release path. Existing release directories are rejected. The [data model](DATA_MODEL.md) describes the tables and their interpretation.

## 5. Package the database outputs

[`src/package_release.py`](../src/package_release.py) separates the full evidence database from the scanner-compatible export:

| Output | Contents | Consumer |
| --- | --- | --- |
| `knowledge.db` | Lifecycle, identity, vendor, distributor, advisory, registry and OVAL evidence | Python query tool and research |
| `package-evidence.db` | Version-specific deps.dev records and commit-specific Scorecard reports, also imported into `knowledge.db` | Offline package and repository queries |
| `package-evidence-inputs.tar.gz`, `package-evidence-sources.json` | Raw API responses and inventory for the package evidence database | Independent offline rebuild |
| `knowledge.db.gz` | Compressed full database | Storage and data distribution |
| `1/xeol.db` | Original Xeol v1 SQLite schema | Stock and maintained Xeol scanners |
| `1/metadata.json` | Scanner schema version, timestamp and database checksum | Scanner database loader |
| `xeol-db.tar.gz` | Compact `xeol.db` and `metadata.json` | Scanner database import |

Packaging adds a database-kind marker to `knowledge.db` and updates the recorded output hashes. The scanner export's metadata and `id` row use the lifecycle snapshot generation timestamp so stock Xeol can order updates. `knowledge.db` retains the foundation timestamp and record-level source times.

Archive member order, timestamps and compression headers are controlled to support repeatable output bytes. Packaging runs once per candidate and rejects an already packaged release.

## 6. Validate the release

[`src/verify.py`](../src/verify.py) checks the candidate against the retained foundation, source snapshot and expected behavior. The checks cover:

- Preservation of historical rows and PURL strings, including reversible quarantine.
- SQLite integrity, logical relationships, provenance and output checksums.
- Required source coverage and agreement between imported lifecycle cycles and source records.
- Reviewed artifact identity proofs and representative positive, negative and ambiguous queries.
- Native advisory, distributor, vendor and OVAL behavior within the implemented scope.
- Scanner integration when a scanner is supplied, including supported input paths and expected failures.

Results are written to `validation.json`; detailed scanner diagnostics are retained under `validation/`. A default refresh requires `bin/xeol`. `--data-only` allows execution without that binary; if a binary exists, it is still used. Always inspect `validation_level` and `scanner_validation.status` to determine which validation ran.

Passing validation establishes that the configured gates passed for this candidate. Coverage, unsupported context and source failures remain separate review items.

## 7. Retain research and rebuild evidence

[`src/backlog.py`](../src/backlog.py) classifies unresolved historical identities and source relationships. Coverage generation also writes `policy-coverage.*` and `mapping-workqueue.*`, separating mapped policies from work that requires artifact, version or deployment context.

[`src/release_evidence.py`](../src/release_evidence.py) records the build context and creates `source-code.tar.gz` and `release-evidence.tar.gz`. The evidence archive includes:

- The exact historical base archive and complete source snapshot.
- The builder source archive and source revision when available.
- Runtime details and hashes of retained code and input files.
- The scanner binary when available, plus matching retained audit reports when supplied.

The release directory includes `build-context.json`, `evidence-manifest.json` and restoration instructions. A Git checkout must be clean when the source evidence is archived. A source archive without Git metadata is also supported, with its files hashed directly.

Backlogs and evidence may be written for a failed candidate. Their presence does not indicate successful promotion.

## 8. Select the validated local release

After validation passes, the optional stock Xeol check (`--stock-xeol PATH`) passes and evidence retention succeeds, `refresh.py` writes a uniquely named, fsynced temporary file and atomically replaces local `latest.json`. It refuses to move the pointer to a source snapshot older than the current one. The pointer identifies the release path, validation level and database, archive and evidence hashes.

Any error before this step leaves the previous pointer selected. A failed candidate or source snapshot may remain for diagnosis. The lower-level build, package and validation commands do not modify `latest.json`.

This is local promotion. GitHub's manual refresh workflow can retain build artifacts, but durable data hosting, scheduled operation and a public database update endpoint require separate configuration. `src/report.py` optionally generates a local report after a build; it is not called automatically by the refresh command.

## Reproducibility and historical replay

A repeatable build requires the same foundation, complete source snapshot, builder code, scanner and relevant runtime/tool versions. The project has recorded byte-identical builds under a fixed Python/SQLite environment; a different runtime can produce different bytes.

Historical validation is time-sensitive. Current-source freshness gates can reject an old snapshot even when its original validation passed. Reconstructing historical database bytes and establishing a current support verdict are separate operations. See [restoration](OPERATIONS.md#preserve-a-complete-rebuild-handoff) and [reproducibility](OPERATIONS.md#reproducibility) for the retained-input procedure and limits.

## Failure handling

| Condition | Result | Operator action |
| --- | --- | --- |
| Base or source hash mismatch | Build stops | Recover the expected bytes and investigate the mismatch |
| Required source unavailable or schema changed | Build stops | Inspect manifests and update the source adapter with evidence |
| Candidate output already exists | Build stops | Select a new output directory |
| Query lacks identity, version or support context | Result remains `unknown` | Supply evidence for the missing context |
| Validation fails | Previous local pointer remains selected | Review `validation.json` and detailed diagnostics |
| Source checkout is dirty or audit bindings differ | Evidence retention stops | Commit intended changes or regenerate matching audits |

For candidate review, promotion, rollback and hosting, use [Build and release operations](OPERATIONS.md).
