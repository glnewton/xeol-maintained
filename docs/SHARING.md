# Distribution and release artifacts

Source code and database releases have separate distribution requirements. The source repository includes the builder, scanner patch, tests, documentation, examples and small dated evidence reports. A complete database release also requires the exact foundation, raw inputs, generated databases and validation artifacts.

## Private GitHub hosting

The collaboration repository is [glnewton/xeol-maintained](https://github.com/glnewton/xeol-maintained), with private visibility and `main` as its default branch. Repository access requires an owner invitation or another explicit access grant.

Clone the repository using [the source setup instructions](GETTING_STARTED.md#source-only-setup), create a topic branch and open a pull request. [CONTRIBUTING.md](../CONTRIBUTING.md) defines evidence and review requirements. Repository settings control collaborator access.

Contributor checks run automatically on pushes and pull requests. The full data refresh workflow is manual-only. It retains Actions artifacts for 90 days; permanent database hosting and scheduled operation remain separate operational work. See [GitHub Actions and hosting](OPERATIONS.md#github-actions-and-hosting).

## Create a clean code handoff

From a clean, committed Git checkout:

```bash
python scripts/package-project.py
```

The script packages the current branch's committed HEAD and verifies the Git bundle:

| File under `artifacts/` | Contents |
| --- | --- |
| `xeol-maintained-code.tar.gz` | Source archive with a `xeol-maintained/` directory prefix |
| `xeol-maintained-code.zip` | The same committed source as a ZIP archive |
| `xeol-maintained.bundle` | Current branch and its reachable Git history |
| `project-SHA256SUMS` | SHA-256 hashes of the three code packages |
| `PROJECT-HANDOFF.txt` | Commit, branch, package scope and setup instructions |

Only committed project files enter the source archives. Databases, downloaded inputs, binaries, toolchains, caches, local Git configuration and credentials are excluded. The script rejects non-ignored working-tree changes and replaces existing code packages under `artifacts/`.

Verify the packages from the repository root:

```bash
sha256sum -c artifacts/project-SHA256SUMS
git bundle verify artifacts/xeol-maintained.bundle
```

Checksums establish consistency with a trusted manifest. They are not publisher signatures.

## Recipient instructions

For a source archive, extract the tar or ZIP file and enter `xeol-maintained/`. For Git history:

```bash
git clone /path/to/xeol-maintained.bundle xeol-maintained
cd xeol-maintained
python -m unittest discover -s tests -v
python scripts/check-docs.py
```

Replace `/path/to/` with the supplied bundle's location. A bundle preserves history but does not configure the hosted collaboration remote. An authorized contributor can add a separate GitHub remote:

```bash
git remote add github https://github.com/glnewton/xeol-maintained.git
git fetch github
```

Using a separate remote preserves the bundle clone's original `origin` setting.

## Data handoff

Keep the following artifacts associated with the same release:

| Artifact | Purpose |
| --- | --- |
| `knowledge.db.gz` | Full evidence database |
| `xeol-db.tar.gz` | Compact scanner database and metadata |
| `summary.json`, `validation.json`, `validation/` | Output hashes, validation scope and diagnostics |
| `sources-manifest.json`, `osv-manifest.json`, `source-exceptions.json` | Download provenance, feed coverage and exceptions |
| Coverage, mapping-workqueue, backlog and review files | Measured scope and unresolved work |
| `build-context.json`, `source-code.tar.gz` | Exact source revision, runtime and input identities |
| `release-evidence.tar.gz`, `evidence-manifest.json`, `RESTORE.txt` | Retained foundation, raw inputs and restoration instructions |
| Complete source snapshot, inside the evidence archive or supplied separately | Every successful response plus `manifest.json`, `osv-manifest.json` and `registry-identities.json` |
| Matching scanner binary and audit receipts, when supplied | Scanner runtime and dependency-audit bindings |

The latest recorded release is `releases/maintained-2026-11-17-r2`; its [dated evidence](evidence/2026-11-17/README.md) records coverage, hashes and restoration results. Its archived builder is `b5e3aec`. Later documentation changes do not change the builder retained in that release. Earlier evaluated releases are documented in [November 13](evidence/2026-11-13/README.md), [November 14](evidence/2026-11-14/README.md), [November 15](evidence/2026-11-15/README.md) and [November 15 r2](evidence/2026-11-15-r2/README.md) reports.

These paths describe separately retained data releases, not files included in a Git clone or code archive. No permanent public database download endpoint is configured. Release maintainers must provide the actual artifacts, expected checksums and applicable distribution terms.

The [complete November 17 source inventory](sources/2026-11-17/README.md) enumerates the foundation and every additional source request. Its [retention receipt](sources/2026-11-17/retention-verification.json) verifies all 666 snapshot files in the evidence archive. Supply that archive with a reproducible data release: source URLs and metadata in Git do not replace the retained raw bytes.

`artifacts/project-SHA256SUMS` covers code packages only. A supplied `artifacts/SHA256SUMS` may cover a larger local release set; preserve its path labels and scope when distributing it. Verify the files against a trusted manifest and retain the exact source/runtime identities.

Before distributing a data release, follow [operations](OPERATIONS.md): inspect validation, source exceptions and verdict changes, test restoration and retain the previous release. Use the [database build guide](BUILD_DATABASE.md#7-retain-the-release-artifacts) for the complete output inventory.

## Data attribution and redistribution

[LICENSE](../LICENSE) covers repository code and the scanner patch. [NOTICE.txt](../NOTICE.txt) records upstream Xeol and major data-source attribution. Third-party databases, feeds and documents retain their publishers' terms.

[DATA_TERMS.md](DATA_TERMS.md) tracks the source-specific redistribution review and unresolved restrictions. For each data family, retain the publisher, applicable license or terms URL, version/date, attribution and redistribution conditions. The remaining work is tracked as [XEOL-012](KNOWN_ISSUES.md#xeol-012-third-party-redistribution-review).

Code hosting does not grant redistribution rights for bulk evidence. Review those rights before publishing a data bundle. Public access to a source document and a SHA-256 hash do not establish a redistribution license.

## Release operations

Maintain durable storage and a retention policy for databases, evidence, manifests and diagnostics. GitHub Actions retention alone is not permanent release storage. Define ownership, update cadence and supported download mechanisms before relying on a scheduled service.

The [known-issues register](KNOWN_ISSUES.md#xeol-011-release-operation-and-evidence-retention) tracks remaining hosting and operational work. The [operations guide](OPERATIONS.md) describes local promotion, rollback, restoration and manual hosted refreshes.
