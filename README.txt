Maintained Xeol data pipeline

This project starts with the byte-verified July Xeol mirror, retains original
facts and advisories, and adds current, evidence-backed resources. It does not
label the entire historical corpus current. Query results distinguish current
project lifecycle, downstream context, historical-only data and unknowns.

Python 3.12 standard library is sufficient for collection, build and queries.
The Debian context evaluator uses the system dpkg version comparator.

Rebuild from retained evidence:
  python src/refresh.py --sources data/sources/2026-11-13 --out releases/NEW_ID

Fetch current sources and create a validated release:
  python src/refresh.py

A failed required source, hash mismatch, parse failure or validation failure
leaves latest.json unchanged. Optional policy/registry failures remain visible
in the evidence manifest. The scheduled GitHub workflow is prepared; it runs
only after this repository is installed in a GitHub repository with Actions
enabled. No remote repository or schedule is created by a local run.

Query lifecycle and registry/advisory evidence:
  python src/query.py --db releases/RELEASE/knowledge.db package pkg:pypi/django@4.2.0
  python src/query.py --db releases/RELEASE/knowledge.db package 'pkg:deb/debian/mariadb-server@1:10.11.6-0+deb12u1' --distro debian:bookworm
  python src/query.py --db releases/RELEASE/knowledge.db vendor 'Access 2010'
  python src/query.py --db releases/RELEASE/knowledge.db sbom inventory.cdx.json --strict-unknown

Explicit --scope upstream permits project-policy queries for distributor
packages; it does not establish the downstream distributor's support status.
OVAL criteria and advisory ranges are retained. Package-level advisory candidates
are not automatically confirmed affected versions. Registry deprecation is
separate from EOL. Microsoft/Adobe support phases and service-pack editions
remain explicit. Unknown dates do not mean unlimited support.

Scanner changes are stored in scanner.patch against the pinned upstream commit.
They preserve Go case and qualifiers, handle scoped npm/PyPI/NuGet identity,
ignore supported zero dates, choose the most specific cycle, skip invalid cycle
labels and retain separate package identities during match deduplication.
The scanner's legacy vulnerability count is not a fresh OSV assessment; use the
query interface for current advisory evidence. The archive's conservative base
age is intentional; research scans must explicitly accept mixed-age data.

Reproducibility: input snapshot hashes and provenance are retained, SQLite
mutation order is fixed, and archive headers are deterministic. Output directories
are never overwritten. Exact database reproducibility can be checked using the
same Python/SQLite runtime and retained input manifest. Source files are omitted
from Git; preserve the evidence archive separately.
