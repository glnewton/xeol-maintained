# AWS support-date comparison

Each database refresh writes `mapping-aws-comparison.csv` in its release directory. Each row compares one service, engine or Kubernetes version, and support phase against the same build’s endoflife.date snapshot. The CSV retains both source values and the publisher URL. It can be used to review date changes before a maintainer updates a lifecycle rule.

The collector requests the public Amazon EKS and Amazon RDS for PostgreSQL calendars every refresh, including after a service leaves the artifact mapping queue. Replay with `--sources` uses the retained mapping observations. For an older snapshot missing one or both calendars, the builder looks for a hash-verified copy of the same AWS URL in the snapshot’s original policy manifest. Missing evidence yields an explicit report row.

## Fields and scope

| Service | Cycle | Standard support | Extended support |
| --- | --- | --- | --- |
| Amazon EKS | Kubernetes version | End of standard support | End of extended support |
| RDS for PostgreSQL | PostgreSQL major version | RDS end of standard support date | RDS end of Extended Support date |
| endoflife.date | Release cycle name | `eolFrom` | `eoesFrom` |

The RDS table’s “Deprecated” label is removed when matching the major version. Only the two support-end columns enter the comparison. Community EOL, deprecation announcements, release dates, pricing start dates, minor engine versions and optional regional API observations describe other events or scopes. [EKS calendar](https://docs.aws.amazon.com/eks/latest/userguide/kubernetes-versions.html) · [RDS PostgreSQL calendar](https://docs.aws.amazon.com/AmazonRDS/latest/PostgreSQLReleaseNotes/postgresql-release-calendar.html)

## Reading the results

- `day_differs` and `month_differs` flag disagreements. Check the release and phase before updating either source.
- `day_matches` confirms the published date. `month_matches_day_unverified` confirms only the month when either source supplies month precision. The CSV preserves the more precise value separately.
- `publisher_not_applicable_catalog_undated` records an explicit AWS “N/A” beside an empty catalog date. `publisher_not_applicable_catalog_dated` flags a catalog date to review.
- `publisher_cycle_missing` and `catalog_cycle_missing` identify a release found on only one side. `publisher_calendar_*` describes collection or parse outcomes. Missing phase values, unrecognized dates, unidentified cycles and duplicate publisher cycles are marked for review. A missing row provides no support verdict.

The December 2 snapshot has 31 matching dates, one month-precision match and two “N/A” extended support values for the 17 versions in the calendars. PostgreSQL 10 illustrates the precision rule. AWS gives April 2023 for the end of standard support, and the catalog gives April 30. The archived comparison lists the publisher rows. The automated report also identifies the 13 earlier EKS cycles that appear only in the catalog, in both phases. [December 2 published comparison](sources/2026-12-02/mapping-aws-comparison.csv)

## Reproduce the report from a clone

From the repository root, run the comparison against the committed factual evidence and catalog without network access.

```bash
python src/aws_comparison.py --catalog database/inputs/products-full.json \
  --evidence database/inputs/mapping-evidence.json --out /tmp/mapping-aws-comparison.csv
```

The same command accepts a release’s `mapping-evidence.json` and the matching source snapshot’s `products-full.json`.
