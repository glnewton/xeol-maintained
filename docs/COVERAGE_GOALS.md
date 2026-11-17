# Coverage goals and comparisons

The recovered July database has **81 products with PURLs and lifecycle cycles**. The November 15 r2 build has **211** on that same structural measure. Its **368/489** PURL/CPE policy union is a different measure: it includes product identifiers as well as package identifiers. The catalog's 90,823 historical rows were not 90,823 verified lifecycle policies.

The immediate goal is to review the current policy catalog, connect artifacts where evidence supports that relationship, and identify required context elsewhere. Broader historical policy recovery is a separate task. Hardware models, hosted services, distributor releases and standards should not be assigned a library's identity merely to increase the count.

## Separate identity, version routing and applicability

New releases report three overlapping PURL categories: package-manager coordinates, container coordinates and source repository coordinates. A source repository PURL refers to a declared commit/tag; it does not identify an installed container, client library or commercial distribution.

`policy-coverage.json` also tests source-reported latest version strings against the published cycle label. It reports policies with at least one matching example, policies requiring a version/context rule and policies without such examples. This is a routing probe; it does not authenticate installed artifacts, establish registry availability or validate every historical release. CPE target constraints, missing entitlement and stale data can still produce unknown.

For example, NVIDIA's newly supplied driver CPE identifies a product, while Linux/Windows branch labels require additional interpretation. It remains unknown for a bare numeric driver version. Eclipse Temurin's five-part numeric versions with a numeric build can now select their numeric cycle. Arbitrary prerelease/build labels remain unassessed unless explicitly published as a cycle.

## Hold the comparison cohort fixed

The comparison tool matches policy slugs present in both snapshots. It reports new/removed catalog entries separately from mapping gains/losses and separates identifiers supplied upstream from local review/reader changes:

```bash
python src/policy_coverage.py \
  --previous docs/evidence/2026-11-15-r2/policy-coverage.json \
  --current releases/maintained-2026-11-17-r2/policy-coverage.json \
  --upstream data/sources/2026-11-17/products-full.json \
  --out releases/maintained-2026-11-17-r2/coverage-delta.json
```

This makes a growing source catalog visible without counting new entries as fixes to the original backlog. `mapping-workqueue.json`/`.csv` route every remaining unmapped policy by its source category and separately list mapped identities with unresolved version examples. Those categories guide research and do not assign support verdicts.

## Evidence for source releases

The reviewed inventory adds GitHub source PURLs for Bitcoin Core, Meilisearch, Notepad++, Weakforced, Chef Supermarket, Chef Workstation and dbt. Each retains repository identity, current/ended tag references and any annotated tag object. Repository, tag version, object hash and curator/publisher project binding must agree. GitHub names are case-insensitive; Go module paths retain case. Older GitHub spellings remain readable, and conflicting owners remain unknown.

The dbt repository rename is confirmed by identical GitHub repository IDs. Its tagged v2 source describes the Rust rewrite and the older Python branch. The source mapping does not establish public PyPI publication for 2.x. Source and registry evidence remain separate; the old spelling alone is not evidence of a different project.

See [the rule workflow](IDENTITY_MAPPINGS.md), [applicability](APPLICABILITY.md) and [the issue register](KNOWN_ISSUES.md).
