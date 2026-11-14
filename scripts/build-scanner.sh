#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
compiler="${GO_BIN:-go}"
upstream_commit=ff0412908debe70980a59dd89faf86c9d403b6c8
if ! "$compiler" version | grep -q '^go version go'; then
  echo 'Set GO_BIN to a Go compiler executable.' >&2
  exit 1
fi
if [ ! -d scanner/.git ]; then
  git clone --no-checkout https://github.com/xeol-io/xeol.git scanner
  git -C scanner checkout "$upstream_commit"
fi
if [ "$(git -C scanner rev-parse HEAD)" != "$upstream_commit" ]; then
  echo 'Scanner HEAD differs from the pinned upstream commit; use a separate clean checkout.' >&2
  exit 1
fi
if git -C scanner apply --check ../scanner.patch 2>/dev/null; then
  git -C scanner apply ../scanner.patch
elif ! git -C scanner apply --reverse --check ../scanner.patch 2>/dev/null; then
  echo 'Scanner source differs from the pinned patch. Review it before building.' >&2
  exit 1
fi
mkdir -p bin
cd scanner
"$compiler" test -p 4 ./internal/purl ./xeol/search ./xeol/db/... ./xeol/match ./xeol/matcher/...
"$compiler" test -p 4 ./cmd/xeol/cli/commands
"$compiler" test -p 4 ./xeol/pkg -run 'Test_PurlProvider_Fails|Test_CsvProvide'
"$compiler" build -p 4 -trimpath -ldflags "-s -w -X main.version=0.10.8-maintained.20261114 -X main.gitDescription=v0.10.8+maintained" -o ../bin/xeol ./cmd/xeol
