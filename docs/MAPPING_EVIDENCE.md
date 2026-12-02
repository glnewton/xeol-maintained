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
