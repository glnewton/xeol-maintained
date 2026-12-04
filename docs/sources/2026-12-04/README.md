# December 4, 2026 database build

This release corrects Apache Subversion 1.14.x and admits the upstream application CPE. Of the 490 current policies, 380 now have a usable PURL or CPE. The mapping queue contains 110 policies. [Coverage](policy-coverage.csv) · [Remaining queue](mapping-workqueue.csv)

## Inputs and transformation

The July 23 foundation supplies the historical rows and scanner schema. The lifecycle API response was generated at 00:13:58 UTC on December 4. The Apache release-line table supplies support phases. Two nondeprecated NVD dictionary entries identify the upstream application and link to Apache. The builder retains the original lifecycle API assertion alongside the publisher decision. If the same CPE has another product owner, the builder withholds the reviewed mapping. [Pinned foundation](../../../historical-target.json) · [Apache table](subversion-release-notes.html) · [NVD response](subversion-nvd-cpes.json) · [Adapter](../../../src/subversion.py)

The main manifest contains 1,082 requests. This targeted refresh reused the December 2 vendor, distributor, OSV, registry, deps.dev and Scorecard inputs, with their original timestamps. The mapping inventory contains another 18 requests. The two AWS public calendars were refreshed on December 4 and matched the previously retained response bytes. Full raw rebuild evidence is retained separately. [Main inventory](sources-manifest.json) · [Mapping inventory](mapping-sources.json) · [Full archive identity](evidence-manifest.json)

The checker compares both AWS service phases to the retained lifecycle catalog. There are 31 exact date matches, one month-only match and two explicit N/A values beside empty catalog dates. The other 26 rows identify 13 older EKS cycles missing from the publisher calendar. [AWS comparison](mapping-aws-comparison.csv) · [Interpretation and offline replay](../../AWS_SUPPORT_COMPARISON.md)

## Validation

In the maintained Python query and SBOM path, the upstream CPE for Subversion 1.14.5 resolves to security-only support and critical bugfixes. Version 1.12.2 resolves to EOL. The prior catalog EOL flag for the 1.14 release line is preserved in the evidence database. Debian Bookworm and Trixie revisions continue through the distributor lookup. Stock Xeol v0.10.8 reads the original schema and uses its own package PURL and distribution CPE matchers.

Builder revision `82a00fa` passed 43 release gates and 52 scoped query cases. The official v0.10.8 binary passed all 12 checks, including rejection of an invalid update checksum and preservation of the installed SQLite and metadata files. [Build summary and checksums](build-summary.json) · [Release gates](validation.json) · [Stock client results](stock-xeol-v0.10.8.json)

The original scanner files are available at [the December 4 first build](https://github.com/glnewton/xeol-maintained/tree/518fce9532dad3b003b35d55b9cdd1be308ecb27/database). The [second build](../2026-12-04-r2/README.md) applies five reviewed historical support dates.

## Use the committed output

```bash
(cd database && sha256sum -c SHA256SUMS)
xeol db import ./database/xeol-db.tar.gz
xeol db status
```

To reproduce the release, use the recorded builder, foundation, source snapshot and runtime in its evidence archive. To reproduce only the mapping data, the public JSON input and builder are sufficient. Contributor CI now replays that transformation and compares the data, indexes and lookup view. [Build guide](../../BUILD_DATABASE.md) · [Mapping evidence guide](../../MAPPING_EVIDENCE.md)
