# Source inventory: November 17, 2026

This inventory records the complete inputs associated with `releases/maintained-2026-11-17-r2`. The builder archived with this release is `b5e3aecbd1bccf47fcf07c4314c58aaa84bb999b`.

## Complete resource list

- [sources.csv](sources.csv): every requested URL, resolved URL when available, result, retrieval time, SHA-256, byte count and retained archive path. There are **677 rows: one pinned historical foundation plus 676 additional source requests**.
- [sources-manifest.json](sources-manifest.json): the original collection manifest, including request attempts, errors, alternatives and source scope. This is a byte-for-byte copy of the snapshot's `manifest.json`.
- [osv-manifest.json](osv-manifest.json): all eight advisory-feed records.
- [registry-identities.json](registry-identities.json): the package identities used to select registry requests.
- [retention-verification.json](retention-verification.json): verification of local input hashes and retained archive contents.

The 676 additional requests include **663 retained resource files and 13 failures**. Downloaded resources include imported data, artifact-identity proofs and supporting policy/research documents. Collection does not establish that every document supplies an applicable lifecycle date. Failed requests remain in the inventory and have no retained response file.

## Source groups

| Manifest prefix | Requests | Retained | Failed |
| --- | ---: | ---: | ---: |
| `adobe` | 1 | 1 | 0 |
| `bitnami` | 2 | 0 | 2 |
| `broadcom` | 2 | 2 | 0 |
| `debian` | 11 | 11 | 0 |
| `dotnet` | 1 | 1 | 0 |
| `grails` | 2 | 2 | 0 |
| `homebrew` | 2 | 2 | 0 |
| `identity-evidence` | 57 | 57 | 0 |
| `laravel` | 1 | 1 | 0 |
| `microsoft` | 2 | 2 | 0 |
| `osv` | 8 | 8 | 0 |
| `policies` | 380 | 373 | 7 |
| `policy-alternatives` | 5 | 5 | 0 |
| `products-full.json` | 1 | 1 | 0 |
| `python` | 1 | 1 | 0 |
| `rapidfort` | 1 | 0 | 1 |
| `redhat` | 1 | 1 | 0 |
| `registry` | 188 | 185 | 3 |
| `spring` | 1 | 1 | 0 |
| `terraform` | 3 | 3 | 0 |
| `ubuntu` | 3 | 3 | 0 |
| `vuetify` | 1 | 1 | 0 |
| `zio` | 2 | 2 | 0 |

The foundation is recorded separately in [historical-target.json](../../../historical-target.json) and as the first CSV row. It is not part of the 676 additional-request count.

The foundation's original retrieval timestamp is not recorded; its archive and database bytes are pinned by SHA-256. Failed-request rows have no response-file hash or archive member because no response body was retained.

This is the maintained ETL's complete input inventory. A complete upstream source set and per-row provenance for the original historical aggregate have not been recovered; that aggregate is retained as the pinned foundation archive.

## Where the original bytes are retained

The Git repository contains the inventory and metadata files above. The raw resource bodies are retained separately:

| Location | Contents |
| --- | --- |
| `data/base/baseline.tar.gz` | Exact pinned historical database archive |
| `data/sources/2026-11-17/` | All 663 resource files plus the collection manifest, OSV manifest and registry selection metadata: **666 files total** |
| `releases/maintained-2026-11-17-r2/release-evidence.tar.gz` | The foundation, complete raw snapshot, exact source archive, scanner and matching retained audit/context files |

**Raw source bodies and the foundation archive are not committed to Git.** Exact reconstruction requires the separately supplied evidence archive, not only a database or this metadata inventory. No permanent download endpoint for that archive is configured; obtain it from the release maintainer. A fresh [database build](../../BUILD_DATABASE.md) downloads current resources and does not reproduce the original bytes when upstream sources have changed.

Expected evidence-archive SHA-256:

```text
ff3740fede4521a925e80a926c6789e3fcd4d99c6bdc15aeb6118ca3c3afba26
```

The [retention verification](retention-verification.json) confirms all **673 retained inputs** match their recorded hashes and are present in that archive, including every snapshot file. Hashes establish byte consistency with the recorded release; they do not establish publisher authentication, policy applicability or redistribution rights.

## Source failures and terms

Inspect failed rows and `alternative_evidence` in the original manifest. A publisher alternative can provide scoped context without supplying a complete replacement lifecycle schedule. See the release's [source exceptions](../../evidence/2026-11-17/source-exceptions.json).

[Data sources](../../DATA_SOURCES.md) explains each source family's role and how dynamic URLs are selected. [Data terms](../../DATA_TERMS.md) records attribution and unresolved redistribution conditions. Source access and retention do not grant a common license to all raw documents.
