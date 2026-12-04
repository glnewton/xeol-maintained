# Retained version parsers

These are pinned upstream copies used for native OSV version ordering. They require no package installation or network access at query time.

- PyPA **packaging 26.3**, limited to `Version` and package identification. Original dual Apache/BSD notices are in `packaging/`.
- AboutCode **Univers 32.0.1**, limited to Maven, RubyGems and NuGet parsers and their utility. Apache/MIT/BSD notices and original per-file notices are in `univers/`.
- **semver 3.1.3**, used by the NuGet parser. 3.1.3 fixes GHSA-3qgw-g8j9-rcg4 (ReDoS in `bump_build`, not reached here) and rejects version strings over 50 characters, which the OSV range evaluator reports as unknown. Original BSD notice is in `semver/LICENSE.txt`.
- Google OSV's **PackagistVersion**, pinned to commit `1e410c098d5832e5269ad83115966466f7e28681`. Only the comparator and its standard-library imports are retained under `osv/`, with Apache attribution. Its documented difference from PHP's treatment of arbitrary qualifier prefixes remains; branch aliases are not treated as concrete release versions.

[VENDOR.json](VENDOR.json) records source-distribution URLs and SHA-256 hashes, original file hashes and retained file hashes. Univers import paths are redirected into the local `_vendor` namespace; its comparison algorithms are unchanged. Unused packaging modules are omitted. The Maven and NuGet comparison vectors are retained under `tests/fixtures/versioning` with attribution.

Unit tests verify retained hashes, 1,010 Maven/NuGet comparison cases, parser documentation examples and OSV event boundaries. Do not run formatters over these copies: update from a verified upstream archive and review any deliberate changes and hash updates together. OSV range handling belongs in `src/osv_ranges.py`.
