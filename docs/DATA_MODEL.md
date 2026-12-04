# Data model and query semantics

The builder copies the pinned historical database and adds evidence tables. Packaging projects the candidate back onto the original Xeol v1 schema for distribution. Rebuild from the base and retained inputs to change the evidence schema.

## Database kinds

| File | `dataset_metadata.kind` | Contents |
| --- | --- | --- |
| `knowledge.db` | `knowledge` | Historical scanner tables plus complete imported evidence |
| `1/xeol.db` | Absent | Original Xeol v1 schema, including its columns, constraints and indexes |

`xeol-db.tar.gz` contains `xeol.db` and `metadata.json` at its root. `knowledge.db.gz` expands to the full database used by `src/query.py` and `xeol assess`.

The export contains `id`, `products`, `cycles`, `purls`, `cpes` and `vulns`, plus SQLite's internal `sqlite_sequence`. The release validator compares the entire SQLite schema catalog with the pinned baseline. The export uses `9999-12-31` for explicit undated non-EOL assertions so stock Xeol can evaluate them without treating a NULL date as year one. That value is a compatibility sentinel. The evidence database preserves the source's original NULL and false flag.

## Table groups

| Tables | Meaning and cautions |
| --- | --- |
| `products`, `cycles`, `purls`, `cpes`, `vulns`, `id` | Legacy-compatible scanner schema; original facts remain historical unless explicit current provenance applies |
| `resources` | Source URL, retrieval time, hash, status, and details for retrieved or failed resources |
| `row_provenance` | Source, as-of timestamp, and reason attached to a table/row identity |
| `current_products`, `lifecycle_evidence` | Current source slug/product links and the original structured cycle records |
| `identity_map`, `identity_warnings` | Verified scoped PURL mappings and reasons to withhold unsafe identities |
| `quarantine` | Original serialized rows, reasons, and source evidence for reversible withholding |
| `identity_bridges`, `vendor_bridges` | Historical-to-current research links; a vendor/name bridge alone is not a version support verdict |
| `advisory_links` | Identity relationships used while preserving old advisory history |
| `vendor_lifecycle` | Publisher, product, edition, release, and phase-aware raw policy payload |
| `advisories`, `advisory_packages`, `feed_coverage` | Retained OSV payloads, package relationships, and counts for eight ecosystem feeds |
| `distro_packages` | Debian suite/binary/version/architecture to source-package and source-version relationship from selected indexes |
| `distro_security`, `distro_support` | Debian Security Tracker payloads and package-specific support exceptions |
| `ubuntu_oval`, `ubuntu_oval_packages` | Retained definitions/criteria and resolved package links |
| `ubuntu_oval_nodes`, `ubuntu_oval_graph_coverage` | Complete test/object/state/variable graphs, reference closure and supported-node coverage |
| `registry_resources` | Selected registry observations, latest releases, deprecation/yank signals; not lifecycle policies |
| `package_evidence_requests`, `depsdev_versions`, `scorecard_reports` | Request provenance and availability, exact package version history, and repository checks bound to a commit. These tables are available in both `knowledge.db` and `package-evidence.db`. [Lookup semantics](PACKAGE_EVIDENCE.md) |
| `dataset_metadata` | Distinguishes full and compact database kinds |

Stock Xeol reads the compact export. Use the full `knowledge.db` for evidence joins and maintained assessments.

## Identity and version

The parser separates PURL type, path, version, qualifiers, and subpath. It normalizes identities by ecosystem: Go paths retain case; PyPI uses lowercase and normalized separators; npm, NuGet, Composer, and Cargo names use lowercase. The PURL scheme and type are case-insensitive and qualifier keys are lowercased. Qualifiers remain part of identity. The one exception is a qualifier spelled with its PURL-spec default value, currently only Maven `type=jar`: the query tool also looks up the identity without it, so `pkg:maven/g/a@1?type=jar` uses the mapping for `pkg:maven/g/a`. Stored identities are not rewritten, and any other qualifier or value, such as `type=pom` or a `classifier`, still requires its own mapping. Docker paths with ambiguous extra namespace components are rejected. This is a focused implementation, not a claim of complete PURL-spec or all-ecosystem support.

The Python lifecycle matcher selects exact cycle labels first, then the most specific matching numeric prefix. Many prerelease and ecosystem-specific version forms remain unmatched. Do not strip qualifiers, guess prerelease policy, or borrow a parent's lifecycle just to increase match counts.

## Lifecycle, phases, and precision

`lifecycle_evidence.payload` retains source cycle fields, including support phases omitted from the legacy flat scanner schema. A source's explicit boolean EOL statement differs from a missing date. Vendor payloads preserve edition, service-pack, mainstream/extended phase, and other context. Red Hat month-level statements are not converted to invented day-level precision. Broadcom parent-release and component-availability dates remain distinct.

The query tool's project/package status can be `eol`, `supported`, or `unknown`. Package and project queries read stored cycle dates the same way: a cycle is EOL on its end date, and a malformed stored date yields `unknown` with the reason `stored EOL date is malformed`. A supported result applies to the source, cycle, scope, and timestamp returned; it is not a support contract. `coverage`, `reason`, `source`, and age fields explain a result. Distributor `support_status` and registry/advisory evidence are separate fields and must not be flattened into lifecycle status.

## Time and provenance

Record retrieval, source generation, publication, mirror packaging, build time, and EOL are different timestamps. Historical provenance uses the base packaging reference without asserting a true original publication date. Python evidence paths share five-day freshness checks: stale policy/advisory inputs do not yield current verdicts, and retained vendor/registry evidence carries explicit usability metadata. Source hashes identify bytes, not freshness or publisher authenticity.

## Advisory semantics

OSV import keeps records that relate to identities in the project catalog, not every record in every bulk feed. `feed_coverage` records full feed counts and matched counts. Native PyPI/Maven/NuGet/RubyGems/Packagist and semantic orderings, explicit versions and finite limits are evaluated with age checks. Git ancestry requires explicitly bound complete local graph/commit evidence. Missing Git context and unsupported orderings/forms remain candidates. `evaluated_range_matches` is the full evaluated-match field; `semver_range_matches` remains its declared-SEMVER subset. Withdrawn advisories are excluded.

Debian compares verified source versions, including epochs and Debian revisions. Exact indexed binary version and architecture establish source relationships; unindexed older versions remain candidates. Ubuntu OVAL uses three-valued boolean evaluation with declared inventory/kernel facts and explicit completeness. Full host evaluation also includes kernel definitions without direct package links. Vulnerability applicability does not establish entitlement or EOL. See [applicability contracts](APPLICABILITY.md). The old `vulns` table remains historical and is not a current OSV assessment.

## Read-only inspection

Use parameterized SQL when adding code. For a local investigation with the optional `sqlite3` CLI:

```bash
sqlite3 -readonly releases/verified-2026-11-13/knowledge.db \
  'SELECT value FROM dataset_metadata WHERE key = "kind";'
sqlite3 -readonly releases/verified-2026-11-13/knowledge.db \
  'SELECT reason, count(*) FROM quarantine GROUP BY reason;'
```

Do not edit generated databases as a contribution. Implement the source or mapping change, preserve its evidence, and rebuild into a new directory.

The [reviewed identity rules](IDENTITY_MAPPINGS.md) retain publisher proof in `identity_map.reason` and row provenance. `policy-coverage.json`/`.csv` measure all policies separately from catalog rows. Debian 13 combined support records retain `supported` exceptions as well as limited/ended rules; source-package identities can be established by the package index even when the security tracker has no CVE records.
