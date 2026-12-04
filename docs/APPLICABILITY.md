# Applicability and explicit policy assessment

The November 15 implementation adds native advisory ordering, vendor phase evaluation, a complete retained Ubuntu OVAL test graph and an explicit Go lifecycle interface. Rebuild `knowledge.db` with current code to obtain the new OVAL graph and Debian source-version/architecture columns. Older data remains readable; missing graph/provenance produces unknown results.

## Explicit lifecycle states in Go

```bash
bin/xeol assess --database releases/maintained-2026-11-17-r2/knowledge.db \
  --file examples/packages.purl --strict-unknown --fail-on-eol
```

Use `knowledge.db` for each PURL's `eol`, `supported` or `unknown` state, mapping provenance, source age, selected cycle and reason. The command runs locally. It rejects stale, future or undated sources, ambiguous ownership, quarantined identities and unsupported version forms. Distribution packages need downstream evidence. `--scope upstream` explicitly selects the upstream project policy.

Exit codes are **0** for normal completion, **1** for the selected EOL failure policy, **2** for strict unknown, and **3** for invalid input or execution errors. Unknown takes precedence over EOL. Python query commands use the same policy/error codes. The existing image/SBOM scanner remains an EOL-finding report; an empty legacy report does not establish support. Its optional vulnerability count is labeled historical, and the new assessment interface omits it.

## Advisory ordering

The query evaluates OSV event intervals, including fixed/last-affected boundaries and finite limits. Limits are independent upper constraints: a version must be before at least one listed limit. They are not paired with introductions. The implementation follows the [OSV reference algorithm](https://ossf.github.io/osv-schema/#evaluation).

| Range/order | Implementation |
| --- | --- |
| Declared SEMVER | Strict SemVer precedence; Go's conventional leading `v` accepted |
| PyPI ECOSYSTEM | PEP 440, including epochs, prereleases, post/dev/local versions |
| Maven ECOSYSTEM | Native Maven qualifier/segment ordering |
| NuGet ECOSYSTEM | Native revision, normalization and prerelease rules |
| RubyGems ECOSYSTEM | Native GemVersion ordering |
| Packagist ECOSYSTEM | Pinned Google OSV Packagist comparator, including PHP-style/four-part releases; branch aliases remain unassessed |
| npm/Go/crates.io ECOSYSTEM | Strict semantic versions; unsupported forms remain candidates |
| GIT | Offline ancestry in an explicitly supplied complete repository, bound to a declared installed commit |
| Unknown orderings | Unassessed |

`evaluated_range_matches` contains assessed native and SEMVER matches. The older `semver_range_matches` field remains the SEMVER subset. Absence from an explicit version list alone does not prove unaffected status. Withdrawn advisories are excluded; stale source evidence cannot establish a current match. A vulnerability range result is not exploitability or lifecycle status.

The pinned parsers and licenses are retained under [src/_vendor](../src/_vendor/README.md), with verified source-distribution/file hashes. Source-only tests require no Python package installation. `python scripts/audit-python-vendor.py` verifies the copies and queries OSV for the three pinned PyPI packages; the pinned Google comparator has separate source provenance.

For Git ranges, a context file may contain a `git` list of objects with `purl`, `repository` (local path) and `commit` (full 40/64-character hash). The PURL identity and version must match the queried component. The local repository's origin must match the advisory repository; shallow/grafted graphs, missing objects and tags/prefixes remain unknown. Introductions, fixes, last-affected commits and independent limits use ancestry, including divergent branches. Transports/lazy fetching are disabled: no repository is downloaded during a query. The version-to-commit link is explicitly caller-declared and is not an artifact authentication claim. Provide this context with `--context`, just like the host example below.

## Ubuntu host evaluation

```bash
python src/query.py --db releases/maintained-2026-11-17-r2/knowledge.db \
  --context examples/ubuntu-host-context.json \
  oval --suite jammy --max-details 20
```

The [example context](../examples/ubuntu-host-context.json) is explicitly **partial**. Supply real installed package names/versions, distribution and kernel facts. Set `complete_inventory: true` only for a complete host inventory: absent packages can then be treated as absent. With a partial inventory, unknown packages remain unknown. Neither context completeness nor entitlement is authenticated by this tool.

The evaluator handles AND/OR/ONE/XOR, negation, extended definitions, package existence, Debian EVR comparisons, Ubuntu codename/family, uname predicates and computed kernel variables. Canonical's retained Jammy/Noble feeds use five supported test types. The builder retains all referenced tests/objects/states/variables and checks graph reference closure and supported node kinds before promotion. Unsupported conditions, missing facts, cycles and stale sources remain unknown.

The `oval` command evaluates full vulnerability definitions, including kernel definitions without direct package links. Output includes total counts, affected/unknown details and explicit omitted-detail counts. `--definition ID` selects one definition. `--fail-on-affected` exits 1 when affected conditions match; `--strict-unknown` exits 2 first when any definition is unknown. Those are vulnerability policies, distinct from EOL.

Package queries also attach `distro_evidence.oval_evaluation` for linked definitions. OVAL applicability does not establish Ubuntu standard/ESM/subscription eligibility; `support_status` remains separate. The evaluator needs the system `dpkg` comparator. Missing comparison capability yields unknown.

## Debian source and architecture evidence

The current adapter retains both bookworm's split support files and trixie's combined `security-support.deb13` format. `non-supported` entries retain version/date ceilings; `limited` patterns remain conditional. Explicit `supported` exceptions override broader patterns as the publisher's checker specifies. That field describes the package-specific security policy; the query does not turn it into an overall distribution lifecycle/eligibility guarantee. All original rules and timestamps remain visible in `support_evidence`.

Binary-to-source transfer now requires the exact indexed binary version and declared architecture (or compatible declared host architecture). The retained indexes cover **bookworm/trixie main and security, amd64 and architecture-all entries**. A current name match alone remains a candidate. Source versions from explicit `Source: name (version)` fields are retained, so a binNMU suffix does not change the source-version support/CVE comparison.

An explicit source-package query can use, for example, `pkg:deb/debian/wpewebkit@2.38.6-1?arch=source` with `--distro debian:bookworm`. The source name must be established in retained tracker evidence. Older unindexed binaries need their own version-specific source relationship. Conflicting PURL, host and explicit distribution contexts are rejected. Package exceptions do not create a blanket support guarantee.

## Vendor phase evaluation

```bash
python src/query.py --db releases/maintained-2026-11-17-r2/knowledge.db \
  vendor 'Access 2010' --publisher Microsoft --edition Standard \
  --release 'Original Release' --phase extended --entitlement active
```

| Publisher | Retained phases |
| --- | --- |
| Microsoft | mainstream, extended, retirement, servicing release |
| Adobe | core, extended |
| Broadcom | service, product EOL; named DLP components stay separate |
| Red Hat | application-stream retirement with month precision |

The verdict applies only to the selected publisher, edition, release and phase. Whenever source records name an edition or release, the caller must declare that selector, even if only one row is published. Ambiguous selection, conflicting records, missing dates and stale evidence yield unknown. Active dates require caller-declared active entitlement before a supported verdict; that declaration is not publisher verification. Microsoft servicing-release end can cap the parent phase. Extended phases do not start during the preceding phase. Exact vendor end days are inclusive: publishers state the last supported day, so the product is still supported on that date. endoflife.date `eolFrom` is the first day of end of life, so lifecycle verdicts report EOL on that date. Both compare against the UTC calendar date. Month precision remains unknown during the published end month, including the month a preceding phase ends. Effective comparison intervals and original payload dates remain visible.

The [issue register](KNOWN_ISSUES.md) tracks missing historical bytes, unsupported contexts and remaining research independently of these evaluators.
