#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
compiler="$(command -v "${GO_BIN:-go}")"
compiler_dir="$(cd "$(dirname "$compiler")" && pwd)"
export PATH="$compiler_dir:$PATH"
export GOTOOLCHAIN=local
export GOFLAGS=-mod=readonly
export CGO_ENABLED=0
auditor="${GOVULNCHECK_BIN:-govulncheck}"
mkdir -p artifacts
status=0
"$auditor" -mode=binary -json bin/xeol > artifacts/scanner-binary-audit.json || status=1
"$auditor" -C scanner -json ./... > artifacts/scanner-source-audit.json || status=1
if [ "$status" != 0 ]; then
  echo 'Scanner vulnerability audit failed; inspect artifacts/scanner-*-audit.json.' >&2
  exit "$status"
fi
python - <<'PY'
import hashlib, json, pathlib
root = pathlib.Path('.')
paths = ['bin/xeol', 'scanner.patch', 'scanner/go.mod', 'scanner/go.sum',
         'artifacts/scanner-source-audit.json', 'artifacts/scanner-binary-audit.json']
context = {'files': {name: hashlib.file_digest((root / name).open('rb'), 'sha256').hexdigest() for name in paths},
           'result': 'source and binary audits passed',
           'local_replacement_note': 'The unversioned ar replacement requires separate regression/backport review; zero tool findings is not upstream fixed-version recognition.'}
(root / 'artifacts/scanner-audit-context.json').write_text(json.dumps(context, indent=2) + '\n')
PY
echo 'Binary and source vulnerability audits passed. Local ar backport tests remain required; see docs/SCANNER_SECURITY.md.'
