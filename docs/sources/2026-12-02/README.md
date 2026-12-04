# December 2, 2026 database build

The release was built with `c9b70b05441b8f5e027a36a28b0430c938c2f1cd` and validated against the official Xeol v0.10.8 binary. The lifecycle snapshot was generated at `2026-12-02T00:18:32Z`.

A later collection on December 2 added deps.dev version histories and OpenSSF Scorecard reports for this same catalog. Its 401 additional requests, raw inputs and standalone SQLite output are published together. [Package evidence supplement](../../PACKAGE_EVIDENCE.md)

## Inputs

1. The July 23 historical Xeol archive supplies the original schema and historical records. The builder verifies the archive and extracted SQLite hashes. [Download the exact foundation](https://hellonico.github.io/xeol-open-db/xeol-db_v1_2026-07-23_025249.tar.gz) · [Pinned hashes](../../../historical-target.json)
2. The endoflife.date v1 API supplies 490 project policies, release cycles and identifiers. The exact response used in the build is committed to the repository. [December 2 API response](https://github.com/glnewton/xeol-maintained/blob/0f70d624a334add20a8c7101226c57b61ba1012c/database/inputs/products-full.json) · [MIT notice](../../../licenses/endoflife-date-MIT.txt)
3. The remaining inputs include publisher lifecycle exports and policy pages, Debian package indexes and support rules, Canonical OVAL, eight OSV feeds, registry data and reviewed publisher or repository proofs. The complete manifest records **679 requests, 658 retained responses and 21 failures**, with original URLs, redirects when available, timestamps, retained filenames and hashes. The CSV includes the historical foundation as an additional row. [Complete CSV](sources.csv) · [Original manifest](sources-manifest.json) · [OSV feeds](osv-manifest.json) · [Registry identities](registry-identities.json) · [Source exceptions](source-exceptions.json)

## Transformation and validation

| Stage | Operation | Implementation |
| --- | --- | --- |
| Extract | Verify the July archive and collect raw publisher responses with checksums | [refresh.py](../../../src/refresh.py), [collect.py](../../../src/collect.py), [registry.py](../../../src/registry.py) |
| Transform and load | Copy the base, validate identities, add lifecycle cycles and retain scoped evidence in SQLite | [build.py](../../../src/build.py), [identity rules](../../../src/identity_rules.json) |
| Package | Produce the full evidence database and the stock Xeol v1 archive | [package_release.py](../../../src/package_release.py) |
| Validate | Check the schema against the foundation, verify file hashes and test query and stock CLI behavior | [verify.py](../../../src/verify.py), [stock client check](../../../scripts/check-xeol-compat.py) |

This build passed 34 release gates, 52 scoped query cases and nine stock CLI checks. Stock Xeol also upgraded an existing July database cache using the standard listing interface. Two package identifiers jointly claimed by Varnish and Vinyl Cache were withheld. [Build context and input hashes](build-context.json) · [Summary](summary.json) · [Validation](validation.json) · [Stock CLI check](stock-xeol-v0.10.8.json) · [July upgrade](stock-july-upgrade.json) · [Coverage](policy-coverage.csv) · [Remaining mappings](mapping-workqueue.csv)

## Use the committed output

Check out commit `0f70d62` for these historical commands and hashes.

The repository contains the finished SQLite database and the archive used by stock Xeol. From the repository root:

```bash
(cd database && sha256sum -c SHA256SUMS)
xeol db import ./database/xeol-db.tar.gz
xeol db status
```

The expected database SHA-256 is `38cef2ee40e7fbc9d7afab287e777ee3be437a8ec39c76d2195cf13dfe68d441`. The expected archive SHA-256 is `2819dc413b6241e59cc76c5a5fbc692862e2ebba0190bfc24f352bf7b2363fbf`. [SQLite file](https://github.com/glnewton/xeol-maintained/blob/0f70d624a334add20a8c7101226c57b61ba1012c/database/xeol.db) · [Download import archive](https://raw.githubusercontent.com/glnewton/xeol-maintained/0f70d624a334add20a8c7101226c57b61ba1012c/database/xeol-db.tar.gz) · [Checksum manifest](https://github.com/glnewton/xeol-maintained/blob/0f70d624a334add20a8c7101226c57b61ba1012c/database/SHA256SUMS)

## Build or reproduce

Run `scripts/build-scanner.sh` followed by `python src/refresh.py` to collect current publisher responses and build a new release. The output can change as publishers update those responses. [Step-by-step build guide](../../BUILD_DATABASE.md) · [ETL reference](../../ETL.md)

A byte-for-byte replay of December 2 requires the exact builder, runtime and all retained inputs. The full raw snapshot and foundation archive are preserved in the separately retained `release-evidence.tar.gz`. The local full `knowledge.db.gz` and the evidence archive have their expected hashes in the build records. Raw publisher bodies beyond the committed lifecycle response remain in the evidence archive. [Evidence archive identity](evidence-manifest.json) · [Restore instructions](../../OPERATIONS.md#preserve-a-complete-rebuild-handoff) · [Data terms](../../DATA_TERMS.md)
