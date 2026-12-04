# Data terms and attribution inventory

This inventory records identified evidence and unresolved redistribution questions. It does not grant one license to every collected document. Preserve source attribution with data artifacts.

The [source catalog](DATA_SOURCES.md) describes each source family's use. The [December 4 build record](sources/2026-12-04-r2/README.md) identifies the public scanner export and the committed MIT-licensed lifecycle input. Its manifest records exact source URLs, retrieval results, hashes and retained paths.

| Family | Evidence | Treatment |
| --- | --- | --- |
| Repository/scanner code | [Apache-2.0](../LICENSE), [NOTICE](../NOTICE.txt) | Retain license and upstream attribution |
| Local scanner ar backport | [Blake Smith MIT notice](../licenses/blakesmith-ar-MIT.txt), also retained inside the scanner patch | Include the MIT notice in source and binary handoffs |
| Retained Python version parsers | [Pinned source/license inventory](../src/_vendor/README.md) and per-file hashes | Retain original Apache/MIT/BSD notices; this code inventory is separate from data-source rights |
| endoflife.date data | Project [MIT license](https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE), [maintainer data-license discussion](https://github.com/endoflife-date/endoflife.date/discussions/5254) | Notice included at [licenses/endoflife-date-MIT.txt](../licenses/endoflife-date-MIT.txt) |
| Historical aggregate | Inspected [mirror repository](https://github.com/hellonico/xeol-open-db) metadata declares no license; its builder downloads an upstream aggregate and adds records | Preserve exact research bytes; public aggregate redistribution terms remain unresolved |
| OSV ZIPs | Official [contributor/license inventory](https://google.github.io/osv.dev/data/) lists different licenses per source | Preserve advisory origins; do not label the combined feed Apache-2.0 or MIT |
| Vendor documents | Original Microsoft, Adobe, Broadcom and Red Hat URLs/hashes in source manifests | Publisher-specific terms and redistribution scope still need recording |
| Debian indexes, support files and tracker | Distinct archive, source-package and security-tracker materials | Preserve package/publisher attribution; assess each family separately |
| Canonical OVAL | Original Canonical resources and Ubuntu-derived source context in the OSV inventory | Do not assume one license for all pages, feeds and entitlement policies |
| Registry/repository metadata | Original registry/repository URL and payload hash | Metadata access does not relicense associated documents/code |
| Google Open Source Insights (deps.dev) | [API data sources](https://docs.deps.dev/api/v3/#data) · [Google APIs Terms of Service](https://developers.google.com/terms) | deps.dev permits caching API responses and licenses its generated data under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Aggregated registry data retains its original source terms. The SQLite transformation selects and indexes version fields. |
| OpenSSF Scorecard and GitHub | [OpenSSF public results](https://github.com/ossf/scorecard#public-data) · [GitHub API terms](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service#h-api-terms) | The snapshot attributes each scan to OpenSSF and stores GitHub repository lookups used to resolve capitalization. The SQLite transformation extracts commit, scan date, tool version and scores. The public manifest identifies every original response. |

Before public bulk data distribution, record exact terms URLs, dates/versions, attribution requirements and unresolved restrictions per family. A restoration archive includes raw third-party material; code-only packages exclude that bulk archive. [XEOL-012](KNOWN_ISSUES.md#xeol-012-third-party-redistribution-review) remains open for unresolved families.
