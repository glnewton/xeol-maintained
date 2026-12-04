# Contributing

Contributions are welcome in source integration, artifact identity, lifecycle and advisory evaluation, reproducibility and documentation. Begin with the [known-issues register](docs/KNOWN_ISSUES.md), [architecture](docs/ARCHITECTURE.md) and [ETL pipeline](docs/ETL.md). Changes to inherited database relationships require the same evidence as new mappings.

## Quick start

Use Python 3.12. No virtual environment or third-party package installation is required for the builder, query tool, or Python tests.

```bash
python -m unittest discover -s tests -v
python scripts/check-docs.py
python -m compileall -q src scripts tests
```

These checks work in a source-only checkout, including an extracted code archive. Create a topic branch, make a focused change and open a pull request in [glnewton/xeol-maintained](https://github.com/glnewton/xeol-maintained). For an offline checkout, follow the [source distribution instructions](docs/SHARING.md#recipient-instructions).

Database builds and integration checks are separate from the source checks. Follow [Getting started](docs/GETTING_STARTED.md) to install a release or [Build the database](docs/BUILD_DATABASE.md) to collect and build one. The [checks workflow](.github/workflows/checks.yml) runs the source checks on pull requests and pushes to `main`. The [scanner workflow](.github/workflows/scanner.yml) builds and audits the patched scanner when its inputs change. The [refresh workflow](.github/workflows/refresh.yml) performs the complete network/data build when manually dispatched and can publish an attested release.

## Choose a contribution

The issue IDs in the documentation, such as `XEOL-003`, are stable register references rather than GitHub issue numbers. Include the relevant ID in an issue or pull request. [Issue templates](.github/ISSUE_TEMPLATE) collect the evidence needed for investigation.

Generated `resource-backlog.csv` distinguishes missing sources from unverified artifact mappings. Start with entries that have both historical PURLs and lifecycle rows; the backlog prioritizes those entries. A matching product name is a research candidate and requires identity evidence before a policy can be applied.

## Evidence required for a data change

Include all of the following in the issue or PR:

1. Exact PURL and version; ecosystem, vendor edition, release, distributor, revision, architecture, and support tier when relevant.
2. Authoritative URL, retrieval date, and the exact passage or structured record establishing the policy. Preserve the downloaded bytes and SHA-256 in a source snapshot when building.
3. The artifact-to-product relationship: a published POM, registry identity, repository metadata, resolved dependency, image SBOM, or another verifiable identity link.
4. Current behavior, expected behavior, and whether the fact means EOL, supported, limited support, deprecated, withdrawn, affected, or unknown.
5. A small regression case when changing parser or matching behavior, plus negative or ambiguous cases that should remain unknown.

Registry publication dates, latest-version numbers, vulnerability records, and a similarly named parent project do not independently establish an EOL date. Avoid copying unsourced dates from mirrors. Preserve phase, precision, edition, and subscription conditions rather than collapsing them to a single date. See [data sources](docs/DATA_SOURCES.md).

## Where changes belong

| Change | Main files | Review requirement |
| --- | --- | --- |
| Collect a resource | `src/collect.py`, `src/refresh.py`, `src/registry.py` | Bound download size, URL and hash retention, explicit failures |
| Parse vendor/distributor evidence | `src/adapters.py` | Small retained fixture; date/column/context cases |
| Map identities or overlay lifecycle | `src/identity_rules.json`, `src/identity_rules.py`, `src/build.py`, `src/core.py` | Authoritative identity, provenance, conservative negative cases |
| Query scoped evidence | `src/query.py` | Explain status, source age, scope, and unknown behavior |
| Change scanner matching | `scanner.patch` | Preserve upstream base and run targeted Go checks |
| Change a release gate | `src/verify.py`, `tests/test_core.py` | Explain why the old expectation changed; do not bypass a failing gate |
| Improve docs | `README.md`, `docs/`, templates | Check links and run documented commands where practical |

Python code uses the standard library and four-space indentation. Existing Python files were formatted with Black 25.1.0; formatting is an optional developer tool, not a runtime dependency. Avoid broad formatting changes in unrelated fixes. Add tests for meaningful parser, identity, scope, and source-integrity behavior; prose corrections do not require new unit tests.

## Scanner changes

The ignored `scanner/` directory is a disposable upstream checkout, not a tracked submodule. `scripts/build-scanner.sh` checks out and verifies the pinned upstream commit, applies `scanner.patch`, runs targeted Go tests, and builds `bin/xeol`. Go 1.27.4 is the current tested toolchain; the November 13 baseline used Go 1.22.12:

```bash
GO_BIN=/absolute/path/to/go scripts/build-scanner.sh
```

When editing the scanner, keep any new Go regression tests in the patch. Export the complete diff from the pinned base, review it, and replace the tracked patch:

```bash
git -C scanner diff ff0412908debe70980a59dd89faf86c9d403b6c8 --binary > scanner.patch
```

That command includes tracked-file changes. Add new intended scanner files to the scanner checkout's Git index first so they appear in the diff. Do not include build outputs or unrelated scanner edits. The build script checks whether the patch applies or is already applied; it also rejects an unexpected checkout HEAD. Shared matching tests use the parent project's `tests/fixtures/lifecycle-matching.json`; keep the documented project layout.

## Review and validation

The [PR template](.github/pull_request_template.md) asks for the problem, resulting behavior, evidence, validation, and open limits. State which checks actually ran. Validation records `validation_level` and `scanner_validation.status`. Full refresh requires the scanner unless explicitly run with `--data-only`. Older reports without these fields can omit scanner checks and must not be described as full validation.

For a data change, rebuild into a **new** release directory, inspect the source exceptions, validation, provenance, and backlog delta, then compare affected positive and negative cases. Do not modify a published database by hand or overwrite the recovered base. See [operations](docs/OPERATIONS.md) for gate and promotion behavior.

Keep working databases and bulk source downloads in the ignored build directories. `database/` holds the reviewed scanner output and selected input files. A small public parser fixture is appropriate when its source and terms are recorded. Exclude credentials, private SBOMs, customer inventories and internal URLs from examples and issue reports. Code contributions use Apache-2.0. Include attribution and applicable terms for third-party material.
