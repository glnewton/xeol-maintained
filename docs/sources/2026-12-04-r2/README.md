# December 4, 2026 database revision 2

This build applies five reviewed end dates to the current upstream product records in the stock-compatible scanner database. The input combines the original December 4 source snapshot with a dated file of independently verified publisher decisions. [Input and publisher sources](../../evidence/2026-12-04-july/scanner-corrections.csv) · [July discrepancy review](../../evidence/2026-12-04-july/README.md)

The original 1,082 collected request records and the mapping, advisory and package inputs carry forward with their existing observation times. One local derived input brings the main manifest to 1,083 entries. To reconstruct this source inventory, append the additional entry to the first release manifest and sort by name. The receipt records the exact hash and snapshot path for the derived input. The source API generation timestamp remains 2026-12-04T00:13:58Z. [Previous input manifest](../2026-12-04/sources-manifest.json) · [Additional input receipt](additional-input.json) · [Builder and output hashes](build-summary.json) · [Full raw evidence archive identity](evidence-manifest.json)

The differences from the first December 4 export consist of five end dates. All 221,664 original July cycle rows match the foundation field-for-field. The schema matches the preceding stock-compatible database. Project and package lookups in the evidence database return the revised date and publisher source. [Database comparison and query checks](scanner-delta.json) · [Release gates](validation.json) · [Stock Xeol v0.10.8 checks](stock-xeol-v0.10.8.json)

## Use the committed output

From the repository root, import the new archive explicitly. Both December 4 builds use the same catalog generation timestamp. The archived input and database checksums distinguish them.

```bash
(cd database && sha256sum -c SHA256SUMS)
xeol db import ./database/xeol-db.tar.gz
xeol db status
```
