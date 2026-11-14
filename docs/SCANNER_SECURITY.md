# Scanner modernization and security checks

The November 14 scanner keeps the pinned Xeol v0.10.8 source foundation and updates its dependency graph, including Syft from 1.10.0 to **1.57.1**, stereoscope to **0.4.1** and the Go compiler to **1.27.4**. Exact module versions and checksums are in the patched `go.mod` and `go.sum`. The module requires Go 1.27.3 or later; 1.27.4 is the tested compiler. Builds disable automatic toolchain switching, require the retained module resolution and produce a pure-Go binary with `CGO_ENABLED=0`.

## Measured audit result

With govulncheck **v1.9.0** and the Go vulnerability database last modified **2026-11-11T02:51:11Z**, the inherited dependency build reported **116 distinct advisories** and 3,620 findings. The modernized source and binary audits report **zero findings**. These are tool results for retained versions, platform and advisory database; they do not establish exploitability of every old finding or absence of unknown vulnerabilities.

The [dated assessment](evidence/2026-11-14/scanner-security.json) binds the audit inputs and raw reports by hash. Later rebuilds need their own audit. CI now runs source and binary audits before promoting a database release and retains their JSON reports even on failure.

### Local ar backport

No published fixed version was available for **GO-2026-6905** in `github.com/blakesmith/ar`. The patch retains an MIT-licensed copy at `scanner/third_party/ar`, derived from `v0.0.0-20190502131153-809d4375e1fb`, with negative-size guards and safe octal-mode parsing. Its original license is included.

An unversioned local replacement is not recognized as an upstream fixed release by govulncheck. Consequently, zero tool findings must be read alongside this explicit mitigation. The backport passed its original tests, malformed-header regressions and a 15-second fuzz run exercising **2,215,919 inputs** without a panic. That finite run is regression evidence, not exhaustive parser verification. Replace the backport with a reviewed upstream fixed version when available.

## Download and extraction changes

Database downloads now use the standard HTTP client or local files. Executable VCS helpers and cloud-provider transports are no longer accepted. Downloads are bounded, written atomically and checked against supplied SHA-256 checksums before replacing a destination. Custom TLS configuration remains available.

Database extraction uses Go's root-relative filesystem API, rejects absolute/traversing paths, links, special entries and duplicate files, and limits file count and decompressed bytes. The broad legacy archive library is removed. Regressions cover sibling-directory traversal, existing symlink escape, duplicate/special entries and checksum failure without replacing a good file.

Docker completion uses the current Moby client with a timeout. Notation configuration uses the supported notation-go API. Table output uses the standard tabwriter; it retains columns and removes trailing padding. Standalone Syft cataloging explicitly registers the pure-Go SQLite driver needed for newer RPM databases.

## Run the checks

After building with [the pinned build script](GETTING_STARTED.md#build-and-use-the-patched-scanner):

```bash
go install golang.org/x/vuln/cmd/govulncheck@v1.9.0
scripts/audit-scanner.sh
```

Set `GO_BIN` and `GOVULNCHECK_BIN` to explicit executables if necessary. The build script already runs the ar backport and focused parser/matching/presenter checks. A full Go suite also exercises upstream CLI behavior and eight historical image fixtures:

```bash
go install github.com/google/go-containerregistry/cmd/crane@v0.22.1
python scripts/prepare-image-fixtures.py
XEOL_BINARY_LOCATION="$PWD/bin/xeol" \
  XEOL_DB_AUTO_UPDATE=false XEOL_DB_VALIDATE_AGE=false \
  XEOL_CHECK_FOR_APP_UPDATE=false CGO_ENABLED=0 \
  go -C scanner test -p 2 ./...
go -C scanner/third_party/ar test ./...
```

The preparation helper pulls the exact digest-pinned, FROM-only fixtures into the test cache without Docker's large VFS build layers. A Docker daemon is still used by the tiny scratch-image tests. All fixture images are cataloged as input. The maintained integration expectations preserve distro qualifiers and refuse to infer downstream support from a PostgreSQL distro revision plus an unqualified upstream mapping; the test separately verifies that PostgreSQL was actually cataloged.

The [remaining issue register](KNOWN_ISSUES.md) covers database evidence, applicability and operational limits separately from scanner dependency checks.
