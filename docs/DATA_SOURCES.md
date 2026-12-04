# Data sources and provenance

The historical snapshot database is one input to the build. Maintained Xeol also collects lifecycle policies, vendor exports, distributor records, advisory feeds, package metadata and artifact-identity evidence. These additional inputs are required to produce the maintained database and its evidence tables.

## Complete source inventory

The [December 4 build record](sources/2026-12-04-r2/README.md) links the current public scanner database to its main and mapping source inventories. This update uses the December 4 lifecycle catalog, Apache and NIST Subversion evidence, fresh AWS calendars, retained December 2 inputs and a local input of five reviewed publisher corrections. The [December 2 record](sources/2026-12-02/README.md) preserves the previous release.

The [November 17 source inventory](sources/2026-11-17/README.md) records the earlier release:

- [sources.csv](sources/2026-11-17/sources.csv): **677 rows: the pinned foundation archive and 676 additional source requests**. Each row records the requested URL, resolved URL when available, retrieval result, timestamp, SHA-256, size and retained archive path.
- [sources-manifest.json](sources/2026-11-17/sources-manifest.json): the original request records, including retries, failures and publisher alternatives.
- [osv-manifest.json](sources/2026-11-17/osv-manifest.json): all eight advisory-feed inputs.
- [registry-identities.json](sources/2026-11-17/registry-identities.json): the identities used to select registry metadata requests.
- [retention verification](sources/2026-11-17/retention-verification.json): hash checks for the downloaded resources and rebuild-archive contents.

That snapshot has **663 successfully retained resource files and 13 failed requests**. Three generated metadata files bring the complete source snapshot to **666 files**. Failed requests remain explicit and are not represented as available source bytes. Collected documents can supply imported data, identity proofs or supporting policy context; collection alone does not establish an applicable lifecycle verdict.

Each new full build writes its own complete `sources-manifest.json` and `osv-manifest.json`. The dated CSV above describes the November 17 release rather than a live list of current responses. The sections below explain the configured source families and how dynamic URLs are selected.

## Source availability and retention

| Location | Contents |
| --- | --- |
| Git repository | Scanner database and archive, December 4 lifecycle API response, complete deps.dev and Scorecard input archive and evidence database, source manifests, collector code and reviewed identity rules |
| `data/base/` | The original foundation archive, extracted database and scanner metadata |
| `data/sources/<snapshot>/` | Original downloaded response files, `manifest.json`, `osv-manifest.json` and `registry-identities.json` |
| `releases/<release>/release-evidence.tar.gz` | The foundation archive, complete raw source snapshot, exact builder source, runtime context and optional scanner/audit artifacts |
| Release directory | Full and compact databases, output hashes, validation, coverage, exceptions and rebuild instructions |

The complete raw response set is retained in `release-evidence.tar.gz`. To reproduce a release byte for byte, obtain its evidence archive and trusted checksum from the release maintainer. A fresh build collects current responses from the original publishers.

For the November 17 release, all 666 snapshot files and the pinned foundation archive were verified in `release-evidence.tar.gz`, including their recorded hashes. The [verification receipt](sources/2026-11-17/retention-verification.json) records the archive hash and scope. Use [Build the database](BUILD_DATABASE.md) for a new collection and [restoration](OPERATIONS.md#preserve-a-complete-rebuild-handoff) for retained inputs.

## Foundation and missing target

The foundation is the [July 23, 2026 mirror archive](https://hellonico.github.io/xeol-open-db/xeol-db_v1_2026-07-23_025249.tar.gz). Its archive and extracted database hashes are pinned in [historical-target.json](../historical-target.json) and verified by the pipeline. July 23 is the mirror's packaging timestamp; it does not establish the age of individual source records.

A complete set of upstream payloads and per-row source provenance for that historical aggregate has not been recovered. This catalog inventories the inputs to the maintained ETL; the recovered aggregate is identified as its foundation.

The September 2, 2026 database remains unrecovered. Its reported timestamp and fingerprint were found through a [MetroStar/epyon CI run](https://github.com/MetroStar/epyon/actions/runs/38499328815). That fingerprint does not supply database bytes and is not an input to the maintained build. [XEOL-001](KNOWN_ISSUES.md#xeol-001-september-database-unrecovered) records the recovery criteria.

## Current inputs

### Package versions and repository security checks

| Source | Selection and use |
| --- | --- |
| Google Open Source Insights (deps.dev) | Query the v3 `GetPackage` endpoint for supported, unqualified registry PURLs. Retain individual versions, publication times, the upstream default flag and deprecation evidence. [API contract](https://docs.deps.dev/api/v3/#getpackage) |
| OpenSSF Scorecard | Query public results for explicit GitHub repository PURLs and retain the scanned commit, scan date, tool version, overall score and individual checks. A 404 can trigger a case-sensitive retry using GitHub’s repository metadata. [Scorecard REST API](https://api.scorecard.dev/) · [GitHub repository API](https://docs.github.com/en/rest/repos/repos#get-a-repository) |

The December 2 supplement publishes every raw response, its manifest and the resulting SQLite evidence database. The guide includes offline replay commands, measured coverage and the next sources under consideration. [Package evidence](PACKAGE_EVIDENCE.md)

### Project lifecycle and release policies

| Source | Exact entry point or selection rule | Use |
| --- | --- | --- |
| endoflife.date catalog | [Products API](https://endoflife.date/api/v1/products/full/) | Product identities, release cycles, EOL dates and explicit lifecycle states |
| Linked project policies | Each HTTPS `links.releasePolicy` URL in the collected catalog, deduplicated by URL | Source context and policy review; all resolved requests are in the dated inventory |
| Microsoft .NET | [Release metadata index](https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json) | Explicit vendor lifecycle overrides |
| Vuetify | [Publisher LTS policy](https://raw.githubusercontent.com/vuetifyjs/vuetify/master/packages/docs/src/pages/en/introduction/long-term-support.md) | Release-policy evidence |

The November 17 collection attempted 380 linked policy-document requests. The policy catalog and the downloaded-document count have different denominators: projects can share a URL, omit one or use separate structured identity evidence.

### Vendor lifecycle exports

| Source | Entry point | Use and scope |
| --- | --- | --- |
| Microsoft | [Lifecycle export page](https://learn.microsoft.com/en-us/lifecycle/products/export) and the XLSX link discovered in its response | Product/release/edition rows and distinct support phases; the exact workbook URL is recorded in the manifest |
| Adobe | [Enterprise EOL matrix](https://www.adobe.com/support/products/enterprise/eol/eol_matrix.html) | Product/edition and core/extended support phases |
| Broadcom | [Product dates](https://ftpdocs.broadcom.com/WebInterface/phpdocs/0/MSPSaccount/COMPAT/AllProdDates.HTML) | Product/release lifecycle rows |
| Symantec DLP | [Publisher product advisory](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/ProductAdvisories/End-of-Service-dates-for-Symantec-Data-Loss-Prevention/16164) | Component and companion-product evidence, retained separately from parent-product dates |
| Red Hat | [Application-stream lifecycle](https://access.redhat.com/support/policy/updates/rhel-app-streams-life-cycle) | Platform/stream/subscription context and date precision |

### Distributor and host-security sources

| Source | Entry point or files | Use |
| --- | --- | --- |
| Debian Security Tracker | [Tracker JSON](https://security-tracker.debian.org/tracker/data/json) | Source-package security state and fixed versions |
| Debian support policy | [Security FAQ](https://www.debian.org/security/faq) | Distributor policy context |
| Debian support rules | [Source-package API](https://sources.debian.org/api/src/debian-security-support/) | Select the versions associated with Bookworm and Trixie; retrieve `security-support-ended.deb12`, `security-support-limited`, `security-support.deb13` and `check-support-status.in` from those exact versions |
| Bookworm package indexes | [Main amd64](https://deb.debian.org/debian/dists/bookworm/main/binary-amd64/Packages.xz), [security amd64](https://security.debian.org/debian-security/dists/bookworm-security/main/binary-amd64/Packages.xz) | Exact binary/source/version relationships |
| Trixie package indexes | [Main amd64](https://deb.debian.org/debian/dists/trixie/main/binary-amd64/Packages.xz), [security amd64](https://security.debian.org/debian-security/dists/trixie-security/main/binary-amd64/Packages.xz) | Exact binary/source/version relationships |
| Canonical OVAL | [Jammy](https://security-metadata.canonical.com/oval/com.ubuntu.jammy.cve.oval.xml.bz2), [Noble](https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2) | Full OVAL test/object/state/variable graphs for host-aware vulnerability evaluation |
| Ubuntu ESM | [Publisher policy](https://ubuntu.com/security/esm) | Support and entitlement context |

Distributor results require the applicable suite, source package, version and architecture. Package indexes do not establish an upstream EOL date. OVAL vulnerability applicability and support eligibility remain separate questions.

### All eight OSV advisory feeds

The collector downloads each ecosystem's complete bulk ZIP. The database imports catalog-linked advisory records and retains the original affected-version ranges; the raw ZIPs remain in the source snapshot.

| Ecosystem | Exact feed |
| --- | --- |
| PyPI | [PyPI/all.zip](https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip) |
| npm | [npm/all.zip](https://storage.googleapis.com/osv-vulnerabilities/npm/all.zip) |
| Maven | [Maven/all.zip](https://storage.googleapis.com/osv-vulnerabilities/Maven/all.zip) |
| Go | [Go/all.zip](https://storage.googleapis.com/osv-vulnerabilities/Go/all.zip) |
| crates.io | [crates.io/all.zip](https://storage.googleapis.com/osv-vulnerabilities/crates.io/all.zip) |
| NuGet | [NuGet/all.zip](https://storage.googleapis.com/osv-vulnerabilities/NuGet/all.zip) |
| RubyGems | [RubyGems/all.zip](https://storage.googleapis.com/osv-vulnerabilities/RubyGems/all.zip) |
| Packagist | [Packagist/all.zip](https://storage.googleapis.com/osv-vulnerabilities/Packagist/all.zip) |

The [OSV data documentation](https://google.github.io/osv.dev/data/) describes feed origins and licensing. An advisory-to-package link is a candidate for version evaluation, not a confirmed affected installation or lifecycle policy.

### Package registry metadata

[`src/registry.py`](../src/registry.py) selects identities from the lifecycle catalog, the reviewed mapping rules and explicit research cases. It collects selected identities rather than an entire registry.

| Registry | Request pattern | Evidence |
| --- | --- | --- |
| [npm](https://registry.npmjs.org/) | `https://registry.npmjs.org/{encoded-name}` | Versions and deprecation signals; Next.js/Renovate also have explicit `/latest` fallbacks |
| [PyPI](https://pypi.org/) | `https://pypi.org/pypi/{encoded-name}/json` | Versions, yanked distributions and inactive classifiers |
| [Maven Central](https://repo.maven.apache.org/maven2/) | `https://repo.maven.apache.org/maven2/{group-path}/{artifact}/maven-metadata.xml` | Published artifact versions |
| [NuGet](https://api.nuget.org/v3/index.json) | `https://api.nuget.org/v3-flatcontainer/{lowercase-name}/index.json` | Published versions |
| [Packagist](https://repo.packagist.org/) | `https://repo.packagist.org/p2/{vendor}/{package}.json` | Versions and abandoned-package signals |
| [crates.io](https://crates.io/) | `https://crates.io/api/v1/crates/{name}` | Versions and yanking signals |
| [RubyGems](https://rubygems.org/) | `https://rubygems.org/api/v1/gems/{name}.json` | Published package metadata |
| [Go module proxy](https://proxy.golang.org/) | `https://proxy.golang.org/{escaped-module}/@v/list` | Published module versions; uppercase path characters use Go proxy escaping |

The dated `registry-identities.json` records the selected PURL for each request filename. The full source manifest records every concrete URL and result, including oversized npm documents and latest-only fallbacks. Publication, deprecation, abandonment and yanking do not independently establish EOL.

### Reviewed artifact-identity evidence

[`src/identity_rules.json`](../src/identity_rules.json) lists every evidence URL required for a reviewed coordinate. Its sources include version-specific PyPI metadata, Composer metadata, Maven POMs, Go module `.mod`/`.info` records, publisher repository files, GitHub repository identities, release-tag references and annotated-tag objects.

The November 17 rules contain 18 coordinates across 17 policies and require 57 distinct proof requests. Missing, changed or contradictory proof fails identity validation. The [identity mapping guide](IDENTITY_MAPPINGS.md) describes the evidence contract. Repository/source PURLs and package-manager PURLs remain distinct artifact classes.

### Additional relationship and research references

These configured resources support mapping review, contamination checks, policy context and backlog classification. Their exact file URLs and success/failure results are included in the full inventory.

| Resource | Source |
| --- | --- |
| Consul and MariaDB Homebrew formulae | [HashiCorp tap](https://github.com/hashicorp/homebrew-tap), [Homebrew core](https://github.com/Homebrew/homebrew-core) |
| Laravel application `composer.json` | [laravel/laravel, 13.x](https://github.com/laravel/laravel/tree/13.x) |
| ZIO metadata and POM; Spring JDBC starter POM; Grails metadata and POM | [Maven Central](https://repo.maven.apache.org/maven2/) |
| Terraform AWS provider metadata, README and versioning policy | [Provider registry](https://registry.terraform.io/v1/providers/hashicorp/aws), [publisher repository](https://github.com/hashicorp/terraform-provider-aws), [versioning documentation](https://developer.hashicorp.com/terraform/tutorials/configuration-language/provider-versioning) |
| Python release policy | [Python Developer's Guide](https://devguide.python.org/versions/) |
| Bitnami Drupal/WordPress and RapidFort WordPress image metadata | [Docker Hub repository API](https://hub.docker.com/v2/repositories/) |

A retained research reference is not automatically a verified artifact mapping. Failed Docker Hub requests remain recorded as failures; they do not supply image contents or an inherited lifecycle policy.

### Conditional publisher alternatives

[`src/collect.py`](../src/collect.py) requests these alternatives only when the corresponding original linked policy request fails:

| Policy | Alternative source | Scope |
| --- | --- | --- |
| Ionic | [Publisher support documentation source](https://raw.githubusercontent.com/ionic-team/ionic-docs/main/docs/reference/support.mdx) | Support policy context |
| Joomla | [Developer roadmap](https://developer.joomla.org/roadmap.html) | Distinct security and bugfix phases |
| WordPress | [Supported versions](https://wordpress.org/documentation/article/supported-versions/) | Courtesy backports remain separate from guaranteed support |
| openSUSE | [Leap 16 support announcement](https://news.opensuse.org/2025/09/03/leap-16-doubles-support/) | Leap 16 scope |
| Kindle | [Amazon support policy](https://digprjsurvey.amazon.com/csad/help/node/GF3LDHSB5YM9BYF7) | Device model and purchase-date conditions |
| Neo4j | [Customer-support reference guide](https://assets.neo4j.com/Official-Materials/Neo4j%20Customer%20Support%20-%20Reference%20Guide.pdf) | Contract terminology; not a complete dated lifecycle schedule |

The November 17 snapshot used five alternatives; Ionic's primary policy request succeeded. Alternative relationships and their scopes are retained in the original manifest.

## Software sources

Data inputs and build dependencies have separate inventories:

- The maintained scanner uses [upstream Xeol at the pinned commit](https://github.com/xeol-io/xeol/tree/ff0412908debe70980a59dd89faf86c9d403b6c8) plus [`scanner.patch`](../scanner.patch). Its upstream Go module declarations and the patch define the scanner dependencies.
- Python version parsers and their original code/license hashes are retained in [`src/_vendor/`](../src/_vendor/README.md) and [`VENDOR.json`](../src/_vendor/VENDOR.json).
- The selected compiler, scanner build information, runtime and input hashes are recorded in `build-context.json`. Building the scanner from source can require Go module downloads; database replay can use the compatible retained scanner binary.
- Dependency audit inputs and limits are documented in [scanner security](SCANNER_SECURITY.md).

The per-release source manifest inventories ETL resource requests. Build dependencies and exploratory investigation downloads are not represented as extra imported lifecycle records.

## Collection and manifests

The collector uses six workers with at most two requests per host, 35-second request timeouts and bounded response sizes. Ordinary resources default to 20 MiB; bulk feeds and selected files have explicit larger limits. Transient HTTP/network failures receive bounded retries and host cooldown. `Retry-After` delays over 30 seconds are recorded as deferred failures.

The complete entry point is [`src/refresh.py`](../src/refresh.py). [`src/collect.py`](../src/collect.py) alone does not collect all publisher exports, distributor indexes, OSV feeds and registry observations required by the configured build. See the [ETL pipeline](ETL.md) for ordering and transformation rules.

Each snapshot retains `manifest.json`, `osv-manifest.json` and `registry-identities.json`. The release copies the collection and advisory manifests into its output directory; the full snapshot is included in `release-evidence.tar.gz`. The builder verifies retained hashes. Required sources are defined by the builder, identity rules and validation gates; a manifest's `required` flag alone is not the complete release policy.

`source-exceptions.json` explains unavailable or superseded endpoints, bounded-download fallbacks and unresolved context. Keep successful responses, failed-request records and scoped alternatives together when distributing a release.

## Add or replace a source

1. Identify the publisher, artifact, version, phase, edition, distributor and subscription scope.
2. Add bounded collection and retain the exact URL, response bytes, retrieval time, hash and failure details.
3. Parse an attributed fixture and test meaningful date, table and context boundaries.
4. Establish artifact identity before applying a lifecycle policy; keep research candidates separate from verified mappings.
5. Preserve original history and row provenance, including reversible withholding and source precedence.
6. Build a new candidate and review verdicts, counts, source exceptions, coverage and backlog changes.
7. Retain the complete snapshot and publish a matching metadata inventory with the release documentation.

For a date dispute, record both sources, their precision and their applicable scope. Upstream, distributor, paid-support and image-maintainer dates can refer to different support obligations.

## Terms and redistribution

See [NOTICE.txt](../NOTICE.txt) and [DATA_TERMS.md](DATA_TERMS.md). Source documents and feeds retain their publishers' terms. The source-specific redistribution review remains open; record applicable terms, attribution and conditions before public bulk distribution. Public access and checksums do not grant a redistribution license.

## Mapping queue sources

AWS EKS and RDS, Repology, NIST, Cisco and Apple supply scoped evidence for queued policies. The mapping collector records its requests in the snapshot’s separate `mapping-evidence/manifest.json`. [Selection rules and endpoints](MAPPING_EVIDENCE.md)
