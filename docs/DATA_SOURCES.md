# Sources and evidence requirements

The project uses a verified historical foundation and separately collected current resources. A downloaded resource is evidence to interpret, not automatically a lifecycle verdict. Exact URLs, timestamps, sizes, hashes, redirects, and failures belong in generated source manifests.

## Foundation and missing target

The actual base is the [hellonico July mirror archive](https://hellonico.github.io/xeol-open-db/xeol-db_v1_2026-07-23_025249.tar.gz). Its archive and extracted database hashes are pinned in [historical-target.json](../historical-target.json) and checked by the pipeline. July 23 is a repackaging timestamp; no stronger freshness claim is justified.

The sought September 2, 2026 database is still unrecovered. A reported build timestamp and database fingerprint were found through a [MetroStar/epyon CI run](https://github.com/MetroStar/epyon/actions/runs/38499328815). That fingerprint is not an archive checksum or possession of the database bytes. [XEOL-001](KNOWN_ISSUES.md#xeol-001-september-database-unrecovered) defines what would count as recovery. See also [upstream issue 603](https://github.com/xeol-io/xeol/issues/603).

## Current inputs

| Source | Resource and use | Scope and limits |
| --- | --- | --- |
| [endoflife.date](https://endoflife.date/api/v1/products/full/) | Full v1 lifecycle API, canonical identities, linked policy resources | Community policy aggregation; verify artifact identity and retain source fields/phase semantics |
| [Microsoft lifecycle](https://learn.microsoft.com/en-us/lifecycle/products/export) | Exported lifecycle workbook | Mainstream, extended, retirement, edition and service-pack conditions remain explicit |
| [Microsoft .NET](https://dotnetcli.blob.core.windows.net/dotnet/release-metadata/releases-index.json) | Channel metadata | Vendor support-end evidence for .NET; not a policy for every related runtime package |
| [Adobe](https://www.adobe.com/support/products/enterprise/eol/eol_matrix.html) | Enterprise support matrix | Product/edition and core/extended phases must be distinguished |
| [Broadcom product dates](https://ftpdocs.broadcom.com/WebInterface/phpdocs/0/MSPSaccount/COMPAT/AllProdDates.HTML) | Official product lifecycle tables | Source rows require product/release context before artifact matching |
| [Symantec DLP advisory](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/ProductAdvisories/End-of-Service-dates-for-Symantec-Data-Loss-Prevention/16164) | DLP release and component resources | Component availability and companion-product dates are not parent-release EOL |
| [Red Hat application streams](https://access.redhat.com/support/policy/updates/rhel-app-streams-life-cycle) | Application stream lifecycles | Preserve month precision, platform, stream and subscription context |
| [Debian Security Tracker](https://security-tracker.debian.org/tracker/data/json) | Source-package security state and fixed versions | Requires matching distributor suite and real source package; not upstream EOL |
| [Debian indexes](https://deb.debian.org/debian/dists/) and [security indexes](https://security.debian.org/debian-security/dists/) | Binary-to-source relationships | Currently bookworm/trixie, amd64, main and security only |
| [Debian security-support source](https://sources.debian.org/api/src/debian-security-support/) | Bookworm split and Debian 13 combined support rules, including supported exceptions | Exact source/version and suite context required; no blanket distribution support guarantee |
| [Canonical OVAL](https://security-metadata.canonical.com/oval/) | Jammy/Noble definitions and complete test/object/state/variable graphs | Boolean/version/kernel evaluation uses declared host inventory; missing facts and support eligibility remain separate |
| [OSV bulk feeds](https://google.github.io/osv.dev/data/) | PyPI, npm, Maven, Go, crates.io, NuGet, RubyGems, Packagist ZIPs | Keep catalog-linked advisory records and raw affected ranges; package candidates are not confirmed affected versions |
| Public package registries | Published metadata and selected deprecation/yank signals | Selected identities only; publication or latest version is not a support policy |
| Official project repositories/policy pages | Identity checks and targeted gap investigation | Include the exact artifact, version, policy passage and evidence chain |

`src/collect.py` lists the initial source requests; `src/refresh.py` adds official exports, distributor indexes and OSV feeds. `src/identity_rules.json` defines required publisher proofs for reviewed coordinates, also included by `src/registry.py` in selected registry metadata. See the [ETL reference](ETL.md) for collection order and the [mapping workflow](IDENTITY_MAPPINGS.md) for identity requirements. Endpoint availability is recorded separately for each snapshot.

## Collection and manifests

The collector uses six workers with at most two requests to a host, 35-second request timeouts, and bounded response sizes. Ordinary resources default to 20 MiB; bulk feeds and selected files have explicit larger limits. It retains download errors rather than manufacturing replacement facts. It retries transient HTTP/network failures up to three times with shared host cooldown and bounded backoff. `Retry-After` delays above 30 seconds are recorded as a deferred failure rather than retried early.

Each retained source snapshot has `manifest.json`; OSV coverage also has `osv-manifest.json`. The builder checks the recorded SHA-256 for used files and enforces a required-source list. Some requests marked optional during collection become necessary to a complete configured build. A manifest's `required` flag alone is not the full release gate; inspect the required list in `src/build.py` and validation results.

`source-exceptions.json` explains unavailable or superseded endpoints, bounded-download fallbacks and unresolved context. Review the selected release's exception count and details; they vary with collection time and are not a count of independent build failures. For example, large npm documents have latest-only fallbacks, and an unavailable Red Hat endpoint is supplemented by the application-stream policy page. The original exception preserves the attempted request and its limits.

## Add or replace a source

1. Establish who publishes the policy and what artifact, version, support phase, geography, edition, or subscription it governs.
2. Add bounded collection and preserve URL, retrieval time, exact bytes, hash, and failure details. Avoid brittle scraping of an entire website when a published export exists.
3. Parse a small public fixture with source attribution. Test ambiguous dates, missing values, table spans, and context that can shift a date into the wrong product.
4. Add an artifact mapping only when the relationship is demonstrated. Keep a candidate resource link separate from a confirmed mapping.
5. Preserve original history and record provenance or reversible withholding. Explain source precedence if two publishers disagree.
6. Rebuild a candidate and inspect changes to verdicts, counts, exceptions, and backlog. Treat unexpected count drops as investigation triggers.

For a date dispute, quote both sources and record their precision and applicable scope. An upstream date, vendor paid-support date, image-maintainer date, and distributor policy can all differ without any one being false. Do not resolve that difference by silently selecting the latest date.

## Terms and redistribution

See [NOTICE.txt](../NOTICE.txt). Upstream Xeol code is Apache-2.0; third-party data and documents retain their own terms. The [terms inventory](DATA_TERMS.md) records confirmed endoflife.date MIT attribution and unresolved source families; the source-by-source redistribution audit is not complete. Before publishing a bulk evidence bundle, record applicable licenses/terms, attribution, and any redistribution restrictions for each source family. Hashes and public HTTP access do not establish permission to relicense or redistribute a document.
