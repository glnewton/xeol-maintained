#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
compiler="${GO_BIN:-go}"
export GOTOOLCHAIN=local
export CGO_ENABLED=0
export GOFLAGS=-mod=readonly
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
# Compare the complete expected source tree without changing the checkout index.
expected_index="$(mktemp)"
trap 'rm -f "$expected_index"' EXIT
GIT_INDEX_FILE="$expected_index" git -C scanner read-tree "$upstream_commit"
GIT_INDEX_FILE="$expected_index" git -C scanner apply --cached ../scanner.patch
if ! GIT_INDEX_FILE="$expected_index" git -C scanner diff --quiet --exit-code -- || \
   [ -n "$(GIT_INDEX_FILE="$expected_index" git -C scanner ls-files --others --exclude-standard)" ]; then
  echo 'Scanner contains changes outside the complete pinned source tree and patch.' >&2
  exit 1
fi
mkdir -p bin
cd scanner
"$compiler" test -p 4 ./internal/file ./internal/purl ./xeol/assessment ./xeol/search ./xeol/db/... ./xeol/match ./xeol/matcher/... ./internal/sigverifier/...
"$compiler" test -p 4 ./cmd/xeol/cli/commands
"$compiler" test -p 4 ./xeol/pkg -run 'TestNew|Test_PurlProvider_Fails|Test_CsvProvide'
"$compiler" test -p 4 ./xeol/presenter/...
"$compiler" -C third_party/ar test ./...
"$compiler" build -p 4 -trimpath -ldflags "-s -w -X main.version=0.10.8-maintained.20261115.3 -X main.gitDescription=v0.10.8+maintained" -o ../bin/xeol ./cmd/xeol
