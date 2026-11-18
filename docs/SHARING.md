# Sharing the project and preparing releases

The shareable **code project** and a reproducible **data release** are separate handoffs. Contributors can read the docs, run Python tests, and propose changes using only the code. Researchers rebuilding a particular database also need the exact base and raw evidence.

## Create a clean code handoff

Commit the intended changes first. From a Git checkout with a clean working tree:

```bash
python scripts/package-project.py
```

The script packages the current branch's committed HEAD, verifies the Git bundle, and writes:

| File under `artifacts/` | Use |
| --- | --- |
| `xeol-maintained-code.tar.gz` | Source with `xeol-maintained/` prefix |
| `xeol-maintained-code.zip` | The same committed source for ZIP users |
| `xeol-maintained.bundle` | Current branch and its reachable history, suitable for `git clone` |
| `project-SHA256SUMS` | Integrity hashes for those three files |
| `PROJECT-HANDOFF.txt` | Packaged commit, branch, archive contents and restore commands |

It refuses uncommitted/untracked non-ignored files so a recipient does not accidentally receive an older committed version than the one you reviewed. Existing handoff files in the ignored `artifacts/` directory are replaced. Only committed project files enter source archives; local databases, Go toolchains, downloads, caches, nested scanner checkout, `.git` configuration, and credentials are excluded. Review what is tracked before sharing: ignore rules do not remove a file already committed.

Validate integrity from the project root:

```bash
sha256sum -c artifacts/project-SHA256SUMS
git bundle verify artifacts/xeol-maintained.bundle
```

Checksums detect changed bytes when compared to a trusted checksum source. They are not publisher signatures.

## Recipient instructions

For source only, extract the tar/ZIP archive and enter `xeol-maintained/`. For Git history:

```bash
git clone /path/to/xeol-maintained.bundle xeol-maintained
cd xeol-maintained
python -m unittest discover -s tests -v
python scripts/check-docs.py
```

The bundle preserves the existing license and development history; it does not supply a public issue tracker or a collaboration remote. To publish later, create the intended hosting repository, set that actual URL as the remote, and push the reviewed branch. Publishing and activating any hosted automation are separate actions; neither the packaging script nor these local preparation steps perform them.

## Private GitHub hosting

The intended destination is [glnewton/xeol-maintained](https://github.com/glnewton/xeol-maintained), with **private** visibility and `main` as the default branch. A private repository is accessible only to the owner and granted collaborators; sending its URL does not grant access.

For the first push, create an empty private repository under `glnewton`, leaving GitHub's README, `.gitignore` and license initialization unchecked. The existing project already contains these files and its development history. The connected GitHub app can identify the account but does not have repository-creation permission; the account owner can create the empty repository through [GitHub's new-repository page](https://github.com/new?owner=glnewton&name=xeol-maintained&visibility=private).

This prepared workspace uses `https://github.com/glnewton/xeol-maintained.git` as `origin`. With access to the created repository, verify that it is private before pushing:

```bash
gh repo view glnewton/xeol-maintained --json nameWithOwner,isPrivate,url
git remote get-url origin
git push --set-upstream origin main
```

The `isPrivate` result must be `true`. A separate checkout cloned from the bundle needs its own remote configured. The push includes committed code, documentation, fixtures and small dated evidence receipts. Bulk source snapshots, generated databases, binaries, toolchains and local credentials are ignored and are not part of the Git handoff.

Source-only contributor checks run automatically on pushes and pull requests. Full data refreshes are **manual-only** until a successful hosted run and durable storage have been reviewed; see [operations](OPERATIONS.md#github-actions-and-hosting). Existing local database releases are unchanged by hosting preparation. Data distribution remains a separate step with the terms review below.

## Data handoff

The latest evaluated release is `releases/maintained-2026-11-17-r2`. Its [dated results](evidence/2026-11-17/README.md) distinguish original July coverage, fixed-cohort identity gains, version routing and remaining work. Its exact archived builder is `b5e3aec`; later documentation commits do not alter that builder. Supply compressed databases, summary/validation/manifests, coverage/workqueue CSVs, diagnostics and `release-evidence.tar.gz` together. The matching optional binary is `artifacts/xeol-maintained-linux-amd64-2026-11-17.tar.gz`, version `0.10.8-maintained.20261117`. The restore comparison can stream the compressed reference databases. Older dated releases below remain evidence, not current-source guarantees.

The November 14 hardened release is `releases/hardened-2026-11-14`. Its [dated evidence](evidence/2026-11-14/README.md) records validation, hashes, a repeated July comparison and a passing clean-directory restoration. Supply its scanner archive (23 MiB), `knowledge.db.gz` (127 MiB), matching summaries/manifests/diagnostics and `release-evidence.tar.gz` (359 MiB). The evidence archive includes the base, raw snapshot, exact code, runtime context, scanner and matching audit reports. The optional current binary archive is `artifacts/xeol-maintained-linux-amd64-2026-11-14.tar.gz`; it includes Apache/MIT notices. Keep that dated binary distinct from the older baseline binary below.

For the November 13 baseline, the already generated local set consists of:

| Artifact | Approximate compressed size | Purpose |
| --- | ---: | --- |
| `releases/verified-2026-11-13/xeol-db.tar.gz` | 23 MiB | Scanner import |
| `releases/verified-2026-11-13/knowledge.db.gz` | 124 MiB | Full evidence/query database; about 1.1 GiB unpacked |
| `artifacts/source-evidence-2026-11-13.tar.gz` | 329 MiB | Raw inputs under `sources/2026-11-13/`; excludes the base |
| `artifacts/xeol-base-2026-07-23.tar.gz` | 12 MiB | Exact recovered foundation; install as `data/base/baseline.tar.gz` |
| Summaries, manifests, validation and backlog files | Varies | Auditable scope, exceptions, diagnostics and research work |

Those paths describe the working release handoff, not files included in the code archive. The [dated evidence snapshot](evidence/2026-11-13/README.md) in Git contains small measured summaries and hashes so source-only recipients can inspect the claims. Complete raw data and generated CSVs remain separate. Obtain the actual files from the sharer; there is no configured permanent download URL.

Include `summary.json`, `validation.json`, both source manifests, `source-exceptions.json`, backlog CSVs and scanner validation logs from the release directory with a data handoff. Preserve the exact source code commit and runtime information. `artifacts/SHA256SUMS`, when supplied with the local complete handoff, covers the selected associated files; `project-SHA256SUMS` covers only code packages and must not be mistaken for the data manifest.

Before declaring a data release ready, follow [operations](OPERATIONS.md): require the intended validation gates, inspect all exceptions and verdict changes, test restoration from retained inputs, and retain the previous release. Public dataset distribution additionally needs the source-specific terms review below.

## Data attribution and redistribution

[LICENSE](../LICENSE) covers repository code and the scanner patch. [NOTICE.txt](../NOTICE.txt) records the upstream Xeol source and major data publishers. The Apache-2.0 code license **does not relicense** the historical database, vendor documents, OSV records, registry data, or other source evidence.

The source-by-source redistribution review is still open ([XEOL-012](KNOWN_ISSUES.md#xeol-012-third-party-redistribution-review)). For each data family, record publisher, license/terms URL, applicable date/version, attribution, redistribution conditions, and any unresolved restrictions. Keep code-only sharing distinct from bulk evidence publishing while that work remains. Do not imply that authenticated HeroDevs data, a vendor support contract, or a publisher endorsement is included.

## Contribution-ready hosting checklist

- Publish the reviewed code commit with README, contribution guide, license, notice, issue templates and PR template.
- Confirm source-only checks run for a sample PR without downloading data.
- Expose the known-issues register and convert selected local IDs to hosted issues if useful; retain the original references.
- Decide who reviews identity/source changes and where contributors should send private reports; no private reporting contact is currently configured.
- Choose durable storage and terms for public data/evidence artifacts, and test restoration before relying on scheduled builds.
- Describe actual release ownership, retention, update cadence and support expectations once established. The current repository supplies preparation, not an operating service or SLA.

The unversioned `artifacts/xeol-maintained-linux-amd64.tar.gz` now points to the current November 17 convenience build (version `0.10.8-maintained.20261117`), not the original November 13 binary. Use a versioned binary archive and matching audit receipt when preserving a dated handoff.
