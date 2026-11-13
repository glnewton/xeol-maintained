# Public examples

These small, manually authored inventories demonstrate behavior; they are not an actual machine inventory or a claim that every illustrated version is a published release.

| File | Use |
| --- | --- |
| [inventory.cdx.json](inventory.cdx.json) | Python query example: Django lifecycle plus a deliberately unresolved ZIO identity |
| [inventory.syft.json](inventory.syft.json) | Go scanner example: Django, Caddy, and unresolved ZIO in its tested Syft JSON input format |
| [packages.purl](packages.purl) | Same three identities for reproducing the inherited direct-PURL CLI crash; not the recommended scanner input |

Follow [getting started](../docs/GETTING_STARTED.md) to install data and run the examples. The Python strict-unknown command intentionally exits 2. The Go scanner should find Django EOL in the recorded database; an absent Caddy or ZIO finding cannot itself distinguish supported from unknown.

Direct `purl:` scanning crashes in the currently pinned CLI because the package-only provider returns no SBOM and the CLI dereferences it. The independent Python query path and the Go `sbom:` example work. See [XEOL-013](../docs/KNOWN_ISSUES.md#xeol-013-direct-purl-scans-crash-the-inherited-cli) for the reproduction and completion criteria.
