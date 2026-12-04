# Package versions and repository security checks

Maintained Xeol uses Google Open Source Insights (deps.dev) to look up published package versions and OpenSSF Scorecard to look up security checks on a specific repository commit. The records are available offline in `database/package-evidence.db` and in the full build’s `knowledge.db`. Only lifecycle and support policy sources can supply an EOL verdict.

## Query the published evidence

From a clone of this repository, run either lookup with Python 3.12.

```bash
python src/package_evidence.py query --db database/package-evidence.db 'pkg:npm/request@2.88.2'
python src/package_evidence.py query --db database/package-evidence.db 'pkg:github/django/django'
```

The first lookup returns the exact version’s publication time, deprecation flag, and registry-supplied reason. The second returns the repository commit, scan date, Scorecard version, overall score and individual check scores. Each result includes the request URL, retrieval time and SHA-256. The full database exposes the same fields under `deps_dev_evidence` or `scorecard_evidence` in `src/query.py package` results. [Download the evidence database](https://raw.githubusercontent.com/glnewton/xeol-maintained/main/database/package-evidence.db)

## Extract, transform and load

1. Select package and repository PURLs from the lifecycle catalog, reviewed identity rules and the registry research list. deps.dev v3 supports Cargo, Go, Maven, npm, NuGet, PyPI and RubyGems. The Scorecard collector selects explicit GitHub repository PURLs. Qualifiers and subpaths fall outside these public lookups. [Identity selection](../src/registry.py)
2. Request deps.dev `GetPackage` for each eligible coordinate and Scorecard’s JSON report for each eligible repository. A Scorecard 404 triggers a GitHub repository metadata request. Retry the Scorecard request if GitHub confirms a spelling that differs only in capitalization. Retain the original lookup and the retry in the manifest. [deps.dev v3 API](https://docs.deps.dev/api/v3/#getpackage) · [OpenSSF public data](https://github.com/ossf/scorecard#public-data) · [GitHub repository metadata](https://docs.github.com/en/rest/repos/repos#get-a-repository)
3. Verify the response hashes and match the returned identities to the requests. Index each deps.dev version verbatim. A missing publication timestamp or deprecation field yields SQL NULL. For Scorecard, bind each report to its repository and commit, preserve the scan date separately from retrieval time, and represent an inconclusive check score of −1 as NULL. A failed request or malformed response gets its own outcome. [Collector and transformation](../src/package_evidence.py) · [Scorecard check definitions](https://github.com/ossf/scorecard/blob/main/docs/checks.md)
4. Write `package-evidence.db`, archive the raw responses, and import the evidence tables into `knowledge.db`. The validator compares the standalone and full database tables and verifies their source references. The scanner distribution continues to use the original Xeol v1 tables. [Build](../src/build.py) · [Packaging](../src/package_release.py) · [Validation](../src/verify.py)

For a versioned package query, `version_observed: false` means that exact version string was absent from the retained response. For repository queries, a tag alone cannot establish that the scan assessed the tagged commit. Compare a full commit hash using `requested_commit_matches`. A fresh download can contain an old scan. Consult both `scan_freshness` and `retrieval_freshness`.

## Rebuild just these sources

The committed archive contains the manifest and every successful response for the two integrations, including GitHub lookups used to resolve repository spelling. These commands verify the download and replay the transformation offline. Run them from the repository root using a new output directory.

```bash
(cd database && sha256sum -c SHA256SUMS)
xeol_work="$(mktemp -d)"
tar -xzf database/inputs/package-evidence-inputs.tar.gz -C "$xeol_work"
python src/package_evidence.py build --sources "$xeol_work" --out "$xeol_work/package-evidence.db"
cmp database/package-evidence.db "$xeol_work/package-evidence.db"
```

The published file used Python 3.12.14 and SQLite 3.53.1. SQLite versions can affect its byte representation. For a live collection against the committed lifecycle catalog, choose new output paths.

```bash
xeol_work="$(mktemp -d)"
python src/package_evidence.py collect --catalog database/inputs/products-full.json --out "$xeol_work/inputs"
python src/package_evidence.py build --sources "$xeol_work/inputs" --out "$xeol_work/package-evidence.db"
```

The full refresh runs both collectors automatically and also updates the lifecycle catalog. `src/refresh.py --sources` replays only the observations retained in the supplied snapshot. [Full build guide](BUILD_DATABASE.md) · [Source terms and attribution](DATA_TERMS.md)

## December 2, 2026 results

| Source | Eligible identities | Observed | Unavailable | Imported evidence |
| --- | ---: | ---: | ---: | --- |
| deps.dev | 165 packages | 164 | 1 | 154,193 exact package versions |
| OpenSSF Scorecard | 182 repositories | 144 | 38 | 2,112 individual check results |

The collectors made 401 requests, including 45 GitHub repository lookups and nine case-corrected Scorecard requests. Seven retries recovered reports. The manifest records 353 successful responses and 48 HTTP 404 responses. Several requests can concern one repository. Source selection and lifecycle policies use the same December 2 catalog as the December 2 scanner database. [Request manifest](https://github.com/glnewton/xeol-maintained/blob/main/database/inputs/package-evidence-sources.json) · [Raw responses and manifest](https://raw.githubusercontent.com/glnewton/xeol-maintained/main/database/inputs/package-evidence-inputs.tar.gz) · [Scanner build record](sources/2026-12-02/README.md)

Builder revision `59dccad` passed 37 release gates, 52 scoped query cases and nine stock Xeol v0.10.8 checks. Offline replay produced the same package evidence SQLite SHA-256, `2e776abfda44fb681c39cabd9dc5e65252bc614ba976374278170146981a9a9b`. The scanner database and import archive also matched the previously published bytes. [Validation and output checksums](sources/2026-12-02/package-evidence-validation.json)

## Sources to evaluate next

The December 2 mapping queue contains 111 policies without an accepted package or CPE identity. The following candidates address different parts of that queue. [Mapping queue](sources/2026-12-02/mapping-workqueue.csv)

| Priority | Source | Evidence and first application |
| --- | --- | --- |
| 1 | AWS EKS and RDS lifecycle APIs | Of the 111 queued policies, 25 describe managed services. EKS supplies standard and extended support dates by Kubernetes version. RDS supplies named support phases and dates by database engine and major version. Start with EKS and RDS PostgreSQL and preserve engine, phase and service scope. [EKS version fields](https://docs.aws.amazon.com/eks/latest/APIReference/API_ClusterVersionInformation.html) · [RDS engine versions](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBMajorEngineVersions.html) · [RDS lifecycle fields](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_SupportedEngineLifecycle.html) |
| 2 | Repology | The catalog already supplies Repology project IDs for 11 queued policies, including Subversion, GHC and rtpengine. The API returns distribution, package name and version. Use those as leads, then verify the artifact in its distribution’s package index. Varnish and Vinyl Cache share the same Repology ID and need publisher evidence to distinguish them. [Repology API](https://repology.org/api) · [Subversion records](https://repology.org/api/v1/project/subversion) |
| 3 | NIST National Vulnerability Database CPE Dictionary | Resolve vendor/product names, deprecated CPEs and their replacements before approving a mapping. Pair each identifier with a publisher policy for the applicable edition and release. [CPE API](https://nvd.nist.gov/developers/products) |
| 4 | Publisher device and firmware bulletins | The queue includes 20 device and 20 OS policies. Cisco EoX can identify milestones for a product ID or software release. Apple’s vintage and obsolete list supplies model-specific hardware service status. Keep hardware service, operating-system updates and firmware support as distinct phases. [Cisco EoX](https://developer.cisco.com/docs/support-apis/eox/) · [Apple service coverage](https://support.apple.com/en-us/102772) |

The next-source evaluation above is now implemented for the documented initial targets. [Mapping evidence and build instructions](MAPPING_EVIDENCE.md)
