# Mapping evidence

Use this dataset to investigate policies in the scanner’s mapping queue. Each lookup keeps the publisher, retrieval time and original response hash. A policy can have several candidates. Acceptance into the scanner requires independent evidence that the artifact and the policy cover the same product, version and support scope.

## Sources and scope

| Source | Selection | Records |
| --- | --- | --- |
| AWS EKS and RDS | EKS and RDS PostgreSQL when their policies appear in the queue | Published version calendars distinguish service release dates, standard support and extended support. Native APIs can supply regional service records. [EKS calendar](https://docs.aws.amazon.com/eks/latest/userguide/kubernetes-versions.html) · [RDS PostgreSQL calendar](https://docs.aws.amazon.com/AmazonRDS/latest/PostgreSQLReleaseNotes/postgresql-release-calendar.html) |
| Repology | Every explicit Repology project ID in the queued policies | Package names, repositories, distribution versions and Repology status. Shared IDs retain both policy associations. [API](https://repology.org/api) |
| NIST CPE Dictionary | Exact application vendor/product pairs under review for Subversion, CockroachDB and GHC | Dictionary names, IDs, deprecation and replacements. Empty results apply only to the requested spelling. Incomplete result sets appear as invalid responses. [Products API](https://nvd.nist.gov/developers/products) |
| Cisco | IOS XE 17.9.x publisher bulletin and optional authenticated EoX lookup for 17.9.1 | Sale, maintenance, security and contract support milestones. [Publisher bulletin](https://www.cisco.com/c/en/us/products/collateral/ios-nx-os-software/ios-xe-17/ios-xe-17-9-x-eol.html) · [EoX API](https://developer.cisco.com/docs/support-apis/eox/) |
| Apple | Worldwide iPhone, iPad and Apple Watch vintage and obsolete sections | Model-specific hardware service classification. Software updates have a separate lifecycle. [Apple service policy](https://support.apple.com/en-us/102772) |

This product uses the NVD API but is not endorsed or certified by the NVD.

## Build and query

1. Run the full refresh to generate the mapping queue and collect the corresponding sources. A default build uses public endpoints. To include AWS API records, configure AWS CLI v2 with permission for EKS DescribeClusterVersions and RDS DescribeDBMajorEngineVersions and set `XEOL_AWS_REGION`. To include the Cisco API, supply a Cisco Support API bearer token in `XEOL_CISCO_EOX_TOKEN`. The collector uses the token only on requests to Cisco.
2. The collector identifies the repository in its User-Agent and spaces requests at least 1.1 seconds apart for Repology and 6.1 seconds apart for NIST. The collector writes its own manifest and original response files under `data/sources/<snapshot>/mapping-evidence/`. These files enter the full release evidence archive. Each release with this input produces `mapping-evidence.json`, `mapping-evidence.db` and `mapping-debian-matches.csv`. The full knowledge database includes the same three mapping tables and the policy lookup view.
3. Rebuild the published standalone SQLite database from the exact factual input in a fresh directory. The public inputs include the fields used by the database and references to the original documents. The full HTTP bodies are retained in the build’s evidence archive. [Transformation code](../src/mapping_evidence.py)

```bash
xeol_work="$(mktemp -d)"
(cd database && sha256sum -c SHA256SUMS)
python src/mapping_evidence.py build --input database/inputs/mapping-evidence.json --out "$xeol_work/mapping-evidence.db"
cmp database/mapping-evidence.db "$xeol_work/mapping-evidence.db"
```

4. Query the published database using SQLite. The view restricts Apple records to the requested device family.

```sql
SELECT source, payload FROM mapping_policy_observations WHERE slug = 'amazon-eks';
SELECT json_extract(payload, '$.model'), json_extract(payload, '$.worldwide_hardware_service')
FROM mapping_policy_observations WHERE slug = 'ipad';
SELECT name, outcome, error FROM mapping_sources WHERE outcome <> 'observed';
```

To collect fresh inputs independently, run the following commands with the desired catalog and mapping queue. Supply `--aws-region REGION` to the standalone collector to enable AWS API requests. Offline transformation uses only the retained responses.

```bash
xeol_work="$(mktemp -d)"
python src/mapping_evidence.py collect --catalog database/inputs/products-full.json \
  --queue docs/sources/2026-12-02/mapping-workqueue.csv --out "$xeol_work/raw"
python src/mapping_evidence.py transform --sources "$xeol_work/raw" --out "$xeol_work/result"
```

The Debian comparison requires the full knowledge database. It matches the exact source-package name and distribution revision from Repology against the retained Debian Bookworm and Trixie main indexes. An exact match confirms the distribution package exists. Upstream support, distribution support and contractual entitlement each need their own policy evidence.

## December 2, 2026 findings

The supplemental collection used public endpoints and the same 490-policy catalog as the December 2 scanner release. It made 18 requests covering 17 of the 111 queued policies. Sixteen responses supplied observations. The exact NVD searches for `cockroachlabs:cockroachdb` and `haskell:ghc` returned empty lists. AWS and Cisco authenticated APIs were tested with fixtures. Their signed endpoints were outside this collection.

| Source | Result | Interpretation |
| --- | ---: | --- |
| AWS public calendars | 7 EKS releases and 10 RDS PostgreSQL major versions | 31 standard or extended support dates agree with the lifecycle catalog to the day. For PostgreSQL 10, AWS specifies April 2023 and the catalog specifies April 30. The publisher calendar verifies only the month. The calendar marks extended support for PostgreSQL 10 and 9.6 as N/A. [Version-by-version comparison](sources/2026-12-02/mapping-aws-comparison.csv) |
| Cisco | 6 IOS XE 17.9.x milestones | Maintenance ends March 30, 2025 and vulnerability/security support ends September 30, 2026. The March 31, 2027 last date of support applies to the contract or warranty scope in the bulletin. |
| Apple | 135 worldwide hardware-service listings | Each listing identifies the model or variant and its vintage or obsolete classification. |
| Repology | 1,353 distribution package records | Seven distinct Debian suite, source-package and revision combinations matched the retained indexes. Eight policy associations result because Varnish and Vinyl Cache share a project identifier. [Debian comparison](sources/2026-12-02/mapping-debian-matches.csv) |
| NIST | 196 Apache Subversion CPE records | These identify dictionary entries for a specific vendor/product pair. A publisher and version scope review is still required to approve a scanner mapping. During a refresh the Apache release-line table is required. A failed NVD dictionary request withholds the Subversion CPE mapping instead of failing the build; a changed NVD anchor still stops it. |

The public SQLite file contains 1,707 observations. Its factual input and source request manifest are available with the release. [SQLite database](https://raw.githubusercontent.com/glnewton/xeol-maintained/0f70d624a334add20a8c7101226c57b61ba1012c/database/mapping-evidence.db) · [Factual input](https://github.com/glnewton/xeol-maintained/blob/0f70d624a334add20a8c7101226c57b61ba1012c/database/inputs/mapping-evidence.json) · [Request manifest](sources/2026-12-02/mapping-sources.json)

The full build passed 40 release gates and 52 scoped query cases. The mapping database reproduced byte for byte from the published factual input. The stock Xeol database and import archive matched their previous hashes, and the official v0.10.8 client passed its nine checks. [Validation record and hashes](sources/2026-12-02/mapping-validation.json)

The refresh now compares the EKS and RDS PostgreSQL calendars on every run. [AWS comparison semantics](AWS_SUPPORT_COMPARISON.md) · [December 4 release](sources/2026-12-04/README.md)
