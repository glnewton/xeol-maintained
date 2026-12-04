# July lifecycle date review

This review traces 4,984 original SQLite cycle IDs across 238 original product IDs to publisher records. The July foundation contains 221,664 cycle rows across 1,891 product records. Many rows repeat a release-line policy across package versions or aliases. A match establishes the named phase for the stated product and release. [Review summary](summary.json) · [Row-level decisions and sources](dispositions.csv) · [Differences by release](cycle-differences.csv)

| Finding for the July row | Rows | Treatment |
| --- | ---: | --- |
| Exact date confirmed | 3,817 | Keep the recorded date. |
| Same calendar month confirmed, day uncertain | 57 | Record the month. This includes 25 CPython rows and 32 Kubernetes 1.28 rows. |
| Exact day supplied within the same month | 155 | Retain the publisher’s day where the field supports that precision. The month-level conclusion stands. |
| Microsoft civil-day boundary | 765 | Keep the July cutoff. The workbook supplies the preceding date and the product page contains a clock without an explicit zone. |
| Different month or year | 88 | Record 52 exact dates and 36 month-only determinations. |
| Sources disagree across months | 102 | Leave the resolved date empty. The scanner retains its historical value. |

Another 216,680 original rows fall outside this review. The 4,984 include 852 rows from the original 50,342-row source-recovery queue. All 852 concern Akeneo. Publisher evidence covers the releases and deployment models identified in the ledger. Two historical branches, 1.1 and 1.2, account for 84 Akeneo rows without a date in the publisher table.

## Dates that changed meaningfully

- Microsoft explicitly extends Dynamics 365 Customer Engagement on-premises 9.1 SP1 extended support to **January 10, 2031**. The July entry said January 10, 2029. Microsoft excludes version 9.0. The date in the phase-specific prose resolves the browser-dependent interpretation of the table’s time field. [Microsoft lifecycle notice](https://learn.microsoft.com/en-us/lifecycle/products/dynamics-365-for-customer-engagement-apps-version-9x-onpremises-update?branch=live)
- Microsoft documents **November 10, 2026** for PowerShell 7.5, versus May 12 in two July release-line rows. Another 170 rows describe individual releases with an unspecified patch. Those rows lack the evidence to inherit Microsoft’s latest-patch support commitment. [Microsoft support policy](https://learn.microsoft.com/en-us/powershell/scripting/install/powershell-support-lifecycle#powershell-end-of-support-dates) · [PowerShell scope review](powershell-release-scope.csv)
- AWS gives **August 31, 2026** for RDS MariaDB 10.5 and **December 31, 2026** for 10.6. July recorded February 28 and July 31 respectively. Versioned catalog records already listed later dates for both lines before July. The August catalog revision records the final December deadline for 10.6. The audit found no dated AWS announcement explaining the revisions. For EKS 1.21, the later AWS calendar explicitly labels February 16, 2023 the end of standard support, matching July. [AWS MariaDB calendar](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/MariaDB.Concepts.VersionMgmt.html) · [AWS source history](aws-calendars.json)
- Node.js 11, Ruby 2.5, 2.6, 3.1 and 3.2, and Django 4.2, 5.0 and 5.1 account for 133 differences already documented before July. The review corrects the historical record for those branches. For CPython 3.10, the July-era schedule specified October 2026. The publisher later confirmed October 1. For 3.11–3.13 the cited table supplies only a month. [Node.js release history](https://raw.githubusercontent.com/nodejs/Release/143dd650cab051b6d66176905da3d9f5f4236b55/schedule.json) · [Ruby release history](https://raw.githubusercontent.com/ruby/www.ruby-lang.org/19de7cf3b3370de21dd6b87b046feddc005a4951/_data/branches.yml) · [PEP 619](https://peps.python.org/pep-0619/)

## When the publisher contradicts itself

The current Kubernetes archive sometimes displays the target date of a final patch in the EOL column. For 1.22, the archived schedule establishes October 28, 2022 and explicitly identifies the later December patch as post-EOL. For 1.25, an updated schedule directly establishes October 28, 2023, one day later than July. The sources for 1.17 agree on January 2021 and those for 1.28 agree on October 2024. Their exact days remain disputed. For 1.16, 1.27, 1.30 and 1.31 even the month remains unresolved. The ledger preserves the competing evidence, with a blank resolved date for these four branches. [Branch-level sources and rationale](kubernetes-sources.json)

Akeneo’s general matrix continued to label 7.0 supported after its dated deadline. Its version guide confirms September 30, 2026 and explains the migration paths for Community and Enterprise users. This corroborates the date on 158 July rows. [Akeneo version guide](https://help.akeneo.com/en_US/everything-you-need-to-know-about-our-pim-versions/pim-versions-v70)

## Where no reference exists

The original schema records **zero publisher lifecycle citations per cycle**. Its cycle permalink is NULL on 221,645 rows, and the other 19 hold a Terraform product slug. Every row has a parent product. Those references comprise 215,054 opaque Xeol identifiers, 6,591 package-registry links and 19 slugs. A parent product reference identifies what was cataloged. It supplies no provenance for the release’s end date. July 23 is the mirror packaging date. The source observation date for each original row is unknown. [Reference inventory and examples](july-references.json)

## Reproduce or look up a decision

Run the checker from the repository root. With the pinned July SQLite file at `data/base/xeol.db`, it verifies the checksum, original cycle ID, product, release line, July date, decision and totals. A single-row lookup also works from the published CSV alone. The original base enables lookups of unreviewed rows.

```bash
python scripts/review-july-lifecycle.py
python scripts/review-july-lifecycle.py --row-id 59164
python scripts/review-july-lifecycle.py --row-id 1
python scripts/review-july-lifecycle.py --proof-zip /path/to/july-lifecycle-review-evidence.zip
```

Each decision records the publisher URL, retrieval time and SHA-256. The evidence ZIP holds response bytes keyed by digest. The public ledger distributes the structured findings and references. The full third-party captures are retained separately under the project’s [data terms](../../DATA_TERMS.md).

The reviewed source input supplies five corrections to the maintained scanner’s current upstream cycles, for Kubernetes 1.25, Node.js 11 and Ruby 2.5, 2.6 and 3.2. The builder checks the expected catalog date, terminal release status and audited proof before applying each change. The schema stores exact days. Month-only, disputed and entitlement-dependent findings remain available through the review lookup. [Scanner input](scanner-corrections.csv) · [Builder](../../../src/july_cycle_review.py)
