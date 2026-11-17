# Recovered July snapshot versus maintained November release

The latest [November 17 results](evidence/2026-11-17/README.md) measure **81 → 222** products with PURLs and lifecycle cycles and **301 → 750** distinct PURL strings linked to cycles. On the fixed 489-policy cohort, identity coverage is **368 → 380**; eleven of twelve gains have matching source-reported version routes, while NVIDIA still needs platform/branch context. The standard July diagnostic keeps six finding changes; fourteen additional source-tag cases produce seven justified new EOL findings.

The latest [November 15 r2 comparison](evidence/2026-11-15-r2/README.md) raises scanner policy coverage to **211 versus July's 81**, with **731 versus 301** distinct PURL strings linked to cycles. PURL/CPE artifact coverage is 368 policies, up from 356 in the preceding maintained release. The same 13-case July diagnostic retains six finding differences. Detailed original tables below remain the November 13 baseline.

The [November 15 evidence](evidence/2026-11-15/README.md) repeats the comparison with refreshed inputs and adds measured applicability, provenance and reader checks. It retains the core coverage and six scanner finding changes below.

The [November 14 evidence](evidence/2026-11-14/README.md) repeats the database/scanner comparison for the hardened release. Core lifecycle/PURL coverage and the six changed scanner cases remain the same; advisory and Ubuntu/Debian evidence has refreshed. The detailed measurements below retain their original November 13 baseline.

The maintained database is an additive reconstruction with revised package mappings and additional evidence, not a recovered copy of a later official Xeol release. This comparison measures the actual July mirror database against `releases/verified-2026-11-13`, using read-only SQL and the same maintained scanner binary on both datasets.

The September 2 database remains unrecovered. Its reported fingerprint is a research lead, not bytes available for this comparison. July 23 is the recovered mirror's packaging date; it does not establish when every underlying record was last updated. [Historical target and foundation](../historical-target.json) documents both cases.

## Counts and useful coverage

| Measure | Recovered July database | Maintained November database | Change |
| --- | ---: | ---: | ---: |
| Product rows | 90,823 | 91,312 | +489 |
| Lifecycle cycle rows | 221,664 | 231,046 | +9,382 |
| Active PURL rows | 84,186 | 84,706 | +520 net |
| CPE rows | 0 | 503 | +503 |
| Historical vulnerability rows | 123,203 | 123,203 | Unchanged |
| Products with both PURLs and cycles | **81** | **201** | **+120; 2.48 times the original count** |
| Distinct PURL strings linked to cycles | **301** | **718** | **+417; 2.39 times the original count** |

The last two rows are structural lifecycle coverage, not counts of confirmed supported installed versions. They are substantially more informative than total catalog size. Product rows can describe aliases or catalog entries without a usable package-to-policy relationship.

There are 489 current-source policies, but only 201 have active scanner PURLs. The Python evidence mapping includes 986 distinct identities across 204 current policy products; that is another denominator, not 986 distinct products. MongoDB, Red Hat's OpenJDK build and Squid have only distributor-form identities in this comparison and are deliberately not materialized as generic scanner PURLs without downstream context. Other policies may cover products with no package identifier. **Do not describe all 489 policies as scanner-mapped.**

## What was retained, changed, and withheld

All original **90,823 products**, **221,664 cycles**, and **123,203 vulnerability rows** remain field-for-field unchanged at their original row IDs. New policy rows coexist with history; active mappings determine which policy the scanner uses. The original base file itself was not edited. The compact export and full evidence database have identical contents in all five legacy tables.

The PURL accounting is exact:

| Treatment of PURL rows | Rows |
| --- | ---: |
| Original rows unchanged | 83,799 |
| Original rows redirected to current product IDs | 231 |
| Original rows withheld from active matching, preserved in quarantine | 156 |
| New active rows | 676 |

Thus `84,186 − 156 + 676 = 84,706` active rows. Redirecting a row does not increase the row count. Every quarantined row was compared to its complete original serialized row; **zero original PURL IDs were lost without preservation**. Preserving old data does not mean treating every old mapping as trustworthy.

The largest withheld group is 145 distributor aliases that need suite/revision/source policy. Other reasons include image tag/digest context, malformed identifiers, ZIO's copied PowerShell lifecycle, a Spring artifact typo, Laravel's application skeleton, an unverified .NET runtime, and unsourced Terraform AWS provider dates. The [issue register](KNOWN_ISSUES.md#xeol-003-unsafe-historical-identities-withheld) explains each group.

## Lifecycle statements changed beyond added rows

For 140 redirected historical/current product pairs, the comparison found 885 shared exact cycle labels. After normalizing date formats and zero-date sentinels, 813 pairs have the same EOL statement and 72 differ. Some historical aliases point to the same current project: the 72 differences represent **66 distinct current project/cycle combinations across 18 projects**, not 72 independent project fixes.

Examples of observed changes:

| Current project / cycle | Historical statement | Maintained statement |
| --- | --- | --- |
| Django 4.2 | 2026-04-30 | 2026-04-07 |
| Python 3.10 | 2026-10-31 | 2026-10-01 |
| Angular 18 | 2025-11-19 | 2025-11-21 |
| Microsoft .NET 9 | 2026-05-12 | 2026-11-10 |
| Redis 6.2 | 2025-02-28 | 2027-04-01 |
| Terraform 1.14 | Explicit not-EOL, no deadline | 2026-08-26 |
| WordPress 4.7 | 2017-06-08 | Explicit not-EOL, no deadline |

These are measured **statement differences**, not independent verification that every replacement policy is correct for every support contract. WordPress accounts for 30 of the pair differences and includes a change from dated EOL to explicit not-EOL. That is a material semantic change to review, not a missing date interpreted as indefinite support. Redis and other vendor/project policies also need phase, license, edition and entitlement context before applying them to a contract. Current source records and provenance are retained for that review.

This exact-label comparison excludes renamed cycles and products without a redirected PURL. Therefore 66 is not the total number of policy differences across the entire catalog. It also does not count changes to latest versions, release dates, or advisories.

## Scanner behavior with the engine held constant

Both databases were scanned with the same maintained binary, the same 13-package Syft fixture, zero-day lookahead, isolated caches, and local-only configuration. Database auto-update and the global age gate were disabled for this mixed-age comparison; database hashes remained checked. The July mirror's empty metadata checksum was filled **only in its disposable test cache** using the unchanged database's hash. No original database or archive was modified.

| Case | July database | Maintained database | Interpretation |
| --- | --- | --- | --- |
| Angular 16.2.0 | No EOL finding | EOL finding | Current package mapping enables the lifecycle match |
| Spring Boot JDBC 2.7.18 | No EOL finding | EOL finding | Correct artifact obtains the Spring Boot policy |
| ZIO schema test version 7.2 | EOL finding | No finding; query withholds identity | Copied PowerShell policy is no longer applied |
| Terraform AWS provider 4.0.0 | EOL finding | No finding; policy unresolved | Unsourced mirror date no longer drives a verdict |
| Laravel skeleton 6.0.0 | EOL finding | No finding; dependency unresolved | Resolve installed framework rather than infer it from template version |
| Debian python3.8 3.8.0 without suite context | EOL finding | No finding; downstream context required | Upstream EOL is no longer treated as distributor support policy |

Six of thirteen cases change. Django, Vuetify, Terraform, Consul and Spring Boot still produce EOL findings; Caddy and the Grails coordinate still produce no finding. Total findings fall from nine to seven because two findings are gained and four unjustified inferences are removed. **Fewer findings is not evidence of better-supported software.** The removed findings become unknown/context-required, not supported.

This is a curated diagnostic fixture reusing maintained validation expectations, not an independent random accuracy benchmark. The synthetic ZIO version intentionally demonstrates cross-project contamination; it is not evidence of a real installed ZIO release. Holding the engine constant isolates database changes; it does not measure additional differences introduced by our scanner patch versus upstream v0.10.8.

## Evidence added outside the old scanner schema

The full `knowledge.db` adds provenance, source hashes/timestamps, reversible quarantine, explicit identity mappings, 4,263 vendor resource rows, 19,988 catalog-linked OSV advisory records, 135,900 Debian binary/source relationships, 48 Debian support exceptions, 76,859 Ubuntu OVAL definitions, and 172 selected registry observations. The old database has no equivalent dedicated tables; it may contain related historical facts in its legacy schema.

These resource counts are not package lifecycle verdicts. Full OSV range applicability, Ubuntu OVAL evaluation, uniform freshness gating, complete distro support, and vendor contract evaluation remain incomplete. The scanner's original 123,203 vulnerability rows are unchanged, so its legacy vulnerability count is still historical. See [known issues](KNOWN_ISSUES.md).

The full evidence database is about 1.1 GiB; the compact scanner export is about 134 MiB, versus about 47 MiB for the recovered database. The compact export drops large evidence tables. Use the Python query with `knowledge.db`, not the scanner export, to inspect those additional resources and explicit unknown states.

## Reproduce and inspect

With the [base and release installed](GETTING_STARTED.md) and the maintained scanner built:

```bash
python src/compare.py --base data/base/xeol.db \
  --release releases/verified-2026-11-13 --scanner bin/xeol \
  --out comparisons/my-july-comparison
```

Use a new output directory. Without `--scanner`, it performs the SQL, preservation and cycle-policy comparison only. Scanner comparison uses the dated thirteen-case file by default; `--cases` can select another case file with `name`, versioned `purl`, and `expected` EOL-finding fields. This helper's fixture construction supports the simple unqualified PURLs in that dated case set; it is not a general SBOM generator for arbitrary qualifier/subpath forms.

The output includes `comparison.json`, `purl-redirects.csv`, and, when scanning, the fixture and both raw scanner reports/errors. Disposable scanner caches are retained under that ignored output directory for inspection. Comparison reads the original databases in read-only mode and does not change `latest.json`.

The committed [machine-readable comparison](evidence/2026-11-13/comparison.json) contains all measured counts, hashes, 72 cycle-pair differences and thirteen scanner outcomes. Input database hashes match the [previously recorded release evidence](evidence/2026-11-13/artifact-hashes.json). The September snapshot gap, mixed freshness, large unmapped backlog and direct-PURL CLI crash all remain open; this comparison does not close them.
