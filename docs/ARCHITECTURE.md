# Architecture

This is an independent reconstruction built around a verified historical Xeol database, not a recovery of the original production builder. The original scanner is available as source; its database production service was not recovered. A community builder evaluated earlier was `Rishang/xeol-operator`, which is not the foundation of this Python pipeline. Inspecting the HeroDevs CLI and container did not yield the original builder or a full local database; that client used an authenticated service.

## Data flow

```mermaid
flowchart TD
    B[Verified July base] --> C[Copy base into a new candidate]
    S[Public source snapshots and hashes] --> A[Parse and verify identities and scope]
    A --> C
    C --> K[Full knowledge database]
    K --> P[Compact scanner export]
    K --> Q[Scoped Python query]
    P --> X[Patched Xeol scanner]
    K --> V[Preservation, integrity, query and optional scanner checks]
    P --> V
    V --> L[Advance local latest pointer on success]
    S --> E[Retained evidence and source exceptions]
    K --> R[Research backlog]
```

`src/refresh.py` coordinates the run. Source collection and candidate creation use new directories. `src/build.py` verifies inputs before copying the base, creates additional tables, overlays current project identities, withholds unsafe historical mappings reversibly, and retains source provenance. Packaging produces two database kinds. Validation checks both preservation and selected current behavior; backlog generation identifies further research work. The local release pointer changes only after validation passes.

The base on disk is never edited. All original product, cycle, and historical vulnerability rows are retained in the candidate. Original PURL strings remain either active or preserved in quarantine; some active rows are reassigned to verified current product IDs. Thus preserving old strings is not a claim that all original relationships remain active or correct.

## Modules and responsibilities

| Module | Responsibility |
| --- | --- |
| `src/collect.py` | Concurrent bounded retrieval, manifests, public lifecycle and policy resources |
| `src/registry.py` | Metadata for selected mapped identities and research cases; not a registry-wide crawl |
| `src/refresh.py` | Base recovery, collection orchestration, release validation and local promotion |
| `src/adapters.py` | Vendor tables, dates, distributor indexes, registry/OVAL parsing |
| `src/build.py` | Base verification, identity overlays, historical quarantine, evidence imports |
| `src/core.py` | Hashing, PURL/CPE parsing and conservative lifecycle cycle selection |
| `src/freshness.py`, `src/osv_ranges.py`, `src/git_ranges.py` | Shared source-age gates, native/semantic ranges and explicit offline Git ancestry |
| `src/identity_rules.py`, `src/identity_rules.json` | Reviewable artifact coordinates and required publisher-evidence validation |
| `src/policy_coverage.py` | Per-policy artifact coverage and remaining identity gaps |
| `src/ubuntu_oval.py`, `src/vendor_policy.py` | Host OVAL conditions and explicit vendor phase/entitlement assessment |
| `src/restore.py` | Verify retained inputs/code and rebuild a release without source downloads |
| `src/release_evidence.py` | Exact code/runtime/input retention and restoration archive |
| `src/package_release.py` | Full/compact database split, deterministic compressed artifacts |
| `src/verify.py` | Preservation, relationship, evidence, query and scanner gates |
| `src/backlog.py` | Classify unresolved source and identity work |
| `src/compare.py` | Read-only row/coverage/policy delta and optional same-engine scanner comparison |
| `src/query.py` | Read-only package, project, vendor and SBOM investigation |
| `src/report.py` | Optional local HTML report from generated summaries and evidence |
| `src/fetch_osv.py` | Standalone OSV snapshot helper; the complete refresh uses its own orchestration |
| `scripts/build-scanner.sh`, `scanner.patch` | Rebuild the maintained scanner from the pinned original source |

## Decisions that protect meaning

**Keep history and current facts separate.** The July mirror is byte-verifiable, but its packaging timestamp does not establish record freshness. New project policies have current-source product IDs and provenance; original history remains inspectable. Scanner metadata keeps conservative historical age instead of certifying the whole database as new.

**Require identity before transferring policy.** A project name, repository, application skeleton, Docker image, distributor binary, or third-party plugin can refer to different artifacts with different maintenance contracts. Name normalization can locate a resource for review; only evidence can establish an artifact-to-policy mapping.

**Return unknown when context is missing.** Publication, deprecation, yanking, vulnerabilities, and EOL are distinct signals. Vendor extended support may depend on edition or entitlement. Distributor backports can keep an old upstream version supported. Missing dates are not evidence of indefinite support.

**Keep a small scanner export and a rich research store.** Xeol schema compatibility is useful for existing scanner workflows. Full source and advisory tables are too large to pretend that the compact database is the complete evidence set. The Python tool refuses a compact database rather than silently losing evidence.

**Treat reproducibility as a measured property.** Input hashes, stable insertion order, and deterministic archive headers support repeatable builds. The recorded byte comparison used the same retained inputs and runtime; cross-runtime identity is not promised.

## Scanner behavior

The patch targets Xeol v0.10.8 at `ff0412908debe70980a59dd89faf86c9d403b6c8`. It preserves Go path case and PURL qualifiers, handles scoped npm and PyPI/NuGet identity normalization, ignores supported zero dates and invalid cycle labels, selects specific cycles, treats date boundaries inclusively, and deduplicates without collapsing separate package identities.

The maintained engines share exact-label/numeric-prefix selection with a common version contract fixture. Numeric versions through five components and numeric build suffixes support the retained JDK forms; unsupported prerelease/distro forms remain unknown. Go `assess` exposes explicit states and is compared with Python for diagnostic and reviewed coordinates. The legacy findings-only scan still cannot distinguish supported from unknown when it returns no finding. [XEOL-008](KNOWN_ISSUES.md#xeol-008-matching-and-cli-contracts-differ) tracks the remaining interface/version limits.

## Repository and generated files

Tracked files are code, patches, documentation, templates, small examples, and dated summary evidence. Generated `data/`, `releases/`, `scanner/`, `toolchain/`, `bin/`, caches, and archives are ignored. Source archives contain only committed files. The raw evidence and base archive must be preserved separately for a complete data rebuild; see [sharing](SHARING.md).
