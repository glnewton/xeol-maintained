# Reviewed artifact mappings

The collector and builder maintain a reviewable [rule inventory](../src/identity_rules.json). It now covers eighteen coordinates across seventeen existing policies: the original eleven package coordinates and seven source repositories. These add no lifecycle dates. The verified July foundation remains unchanged. [Coverage goals](COVERAGE_GOALS.md) distinguish identity counts, source artifacts, version routing and applicability.

| Policy | Artifact |
| --- | --- |
| Thumbor | `pkg:pypi/thumbor` |
| Twig | `pkg:composer/twig/twig` |
| cert-manager | `pkg:golang/github.com/cert-manager/cert-manager` |
| Dapr | `pkg:golang/github.com/dapr/dapr` |
| Telegraf | `pkg:golang/github.com/influxdata/telegraf` |
| MetalLB | `pkg:golang/go.universe.tf/metallb` |
| Kuma | `pkg:golang/github.com/kumahq/kuma/v2` and `/v3` |
| Cloud SQL Auth Proxy | `pkg:golang/github.com/GoogleCloudPlatform/cloud-sql-proxy/v2` |
| Kotlin | `pkg:maven/org.jetbrains.kotlin/kotlin-compiler` |
| Apache Hop | `pkg:maven/org.apache.hop/hop-core` |
| Bitcoin Core | `pkg:github/bitcoin/bitcoin` |
| Meilisearch | `pkg:github/meilisearch/meilisearch` |
| Notepad++ | `pkg:github/notepad-plus-plus/notepad-plus-plus` |
| Weakforced | `pkg:github/powerdns/weakforced` |
| Chef Supermarket | `pkg:github/chef/supermarket` |
| Chef Workstation | `pkg:github/chef/chef-workstation` |
| dbt source | `pkg:github/dbt-labs/dbt` |

Kotlin's compiler coordinate does not automatically map every JetBrains library. Apache Hop core does not map unrelated plugins or clients. A module or library dependency does not establish the version of its containing server.

## Evidence required

Each rule records a concrete published version and exact evidence URLs. A full refresh downloads these resources under `identity-evidence/` and retains their hashes and timestamps. The builder checks them before creating a candidate:

- Go module declarations must equal the coordinate. The Go proxy's version, repository, full origin hash and tag must agree. The lifecycle source must link the same project, with MetalLB's retained curator source declaring its repository explicitly.
- Python registry metadata must identify the published package/version, and the versioned publisher manifest must declare that package.
- Composer metadata must associate the concrete release with the same source repository.
- Maven POM coordinates and versions must match. Publisher SCM or a matching retained parent POM establishes the project; a similar artifact name is insufficient.
- GitHub source coordinates must match retained repository metadata, exact current/ended tag references and annotated tag objects. Curator repository bindings must be in structured front matter. A commit alone is not converted into a release version.

Missing evidence, modified bytes, changed publication origins, absent policy cycles and project migrations block the release. Both Python and Go reject a `/vN` Go module with a different declared major version. No installed version is inferred from a repository's default branch.

Evidence age is the older of the lifecycle generation and required identity evidence. The source generation time is not reset by collecting a package manifest. Original historical strings remain preserved; valid matching coordinates can be redirected to current policy without rewriting historical cycles.

## Literal CPEs

The Python query also accepts escaped literal punctuation in formatted CPE 2.3 identities. This enables the retained Erlang `erlang\/otp` and Joomla `joomla\!` mappings. Escaped separators remain part of a field. Wildcards, unsupported encodings, dangling escapes and edition/target constraints remain unknown.

## Discrepancy found while reviewing dbt

The repository-name discrepancy is now resolved: both names resolve to GitHub repository ID 53548867. The v2 source tag and root manifest identify the Rust rewrite; the README directs Python v1 development to `1.latest`. A source-repository mapping is enabled. Public PyPI still reports a different publication line, so no new `pkg:pypi/dbt-core` mapping is enabled. A repository rename does not by itself establish package availability or distribution-specific version scope.

## Contributing another mapping

Add a concrete coordinate, published anchor, publisher relationship and evidence parser to the rule inventory. Keep source-specific terms with the input. Add positive and contradictory artifact examples to [the semantic checks](../tests/test_identity_rules.py). A normal full refresh collects the required evidence automatically:

```bash
python -m unittest discover -s tests -v
python src/refresh.py
```

Older source snapshots without the newly required identity evidence will fail the current builder. Restore an older release with its own archived builder, or collect a new snapshot. Do not modify an immutable release or silently omit failed rules.

Every new release writes `policy-coverage.json` and `policy-coverage.csv`: one row per policy, with scanner PURLs, usable CPEs, ambiguous identities and remaining project-only lookup. These measurements distinguish explicit project queries from artifact matching and do not claim installed-package accuracy. See [the issue register](KNOWN_ISSUES.md) and [usage contracts](APPLICABILITY.md).
