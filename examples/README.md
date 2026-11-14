# Public examples

These small, manually authored inventories demonstrate behavior; they are not an actual machine inventory or a claim that every illustrated version is a published release.

| File | Use |
| --- | --- |
| [inventory.cdx.json](inventory.cdx.json) | Python query example: Django lifecycle plus a deliberately unresolved ZIO identity |
| [inventory.syft.json](inventory.syft.json) | Go scanner example: Django, Caddy, and unresolved ZIO in its tested Syft JSON input format |
| [packages.purl](packages.purl) | Same three identities for maintained direct-PURL scanning |

Follow [getting started](../docs/GETTING_STARTED.md) to install data and run the examples. The Python strict-unknown command intentionally exits 2. The Go scanner should find Django EOL in the recorded database; an absent Caddy or ZIO finding cannot itself distinguish supported from unknown.

Direct `purl:` scanning works in the maintained November 14 CLI, which guards the missing source SBOM and rejects package-only API uploads before network access. Both examples remain local. See [XEOL-013](../docs/KNOWN_ISSUES.md#xeol-013-direct-purl-scans-crash-the-inherited-cli) for the reproduction and completion criteria.
