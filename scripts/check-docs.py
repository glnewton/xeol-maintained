"""Check repository Markdown file links and heading anchors without dependencies."""

import pathlib
import re
import sys
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[1]
LINK = re.compile(r"!?\[[^\]\n]*\]\((<[^>]*>|[^\s)]+)(?:\s+[^)]*)?\)")


def prose(path):
    """Ignore fenced examples so shell/JSON text is not interpreted as Markdown."""
    fence = None
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        marker = re.match(r"^\s*(`{3,}|~{3,})", line)
        if marker:
            token = marker[1]
            if fence is None:
                fence = token
            elif token[0] == fence[0] and len(token) >= len(fence):
                fence = None
            continue
        if fence is None:
            yield number, line


def anchors(path):
    found = set()
    duplicates = {}
    for _, line in prose(path):
        heading = re.match(r"^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$", line)
        if heading:
            label = re.sub(r"!?\[([^]]+)\]\([^)]*\)", r"\1", heading[1])
            slug = re.sub(r"[^\w\- ]", "", label.lower()).replace(" ", "-")
            index = duplicates.get(slug, 0)
            duplicates[slug] = index + 1
            found.add(slug + (f"-{index}" if index else ""))
        found.update(re.findall(r'<a\s+(?:id|name)=["\']([^"\']+)', line))
    return found


def main():
    files = sorted(
        {
            *ROOT.glob("*.md"),
            *(ROOT / "docs").rglob("*.md"),
            *(ROOT / "examples").rglob("*.md"),
            *(ROOT / ".github").rglob("*.md"),
        }
    )
    failures = []
    checked = 0
    anchor_cache = {}
    for path in files:
        for number, line in prose(path):
            line = re.sub(r"(`+).*?\1", "", line)
            for match in LINK.finditer(line):
                raw = match[1].strip("<>")
                url = urllib.parse.urlsplit(raw)
                if url.scheme or url.netloc:
                    continue
                checked += 1
                target = (
                    (path.parent / urllib.parse.unquote(url.path)).resolve()
                    if url.path
                    else path
                )
                problem = None
                if not target.is_relative_to(ROOT):
                    problem = "link escapes the project"
                elif not target.exists():
                    problem = "missing file or directory"
                elif url.fragment and target.suffix.lower() == ".md":
                    if target not in anchor_cache:
                        anchor_cache[target] = anchors(target)
                    if urllib.parse.unquote(url.fragment) not in anchor_cache[target]:
                        problem = "missing heading anchor"
                if problem:
                    failures.append(
                        f"{path.relative_to(ROOT)}:{number}: {problem}: {raw}"
                    )
    for failure in failures:
        print(failure, file=sys.stderr)
    if failures:
        return 1
    print(f"Checked {checked} local links in {len(files)} Markdown files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
