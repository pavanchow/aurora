#!/usr/bin/env python3
"""Check repository-relative links and GitHub-style anchors in the docs.

Stdlib only. Run from the repository root (the script also finds the root from
its own path). External URLs are ignored; missing local files and unknown
fragment anchors are reported as ``file:line: link`` and set a non-zero exit.
"""

from __future__ import annotations

import re
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEXT_FILES = [
    ROOT / "README.md",
    ROOT / "CONTRIBUTING.md",
    ROOT / "SECURITY.md",
    ROOT / "AGENTS.md",
    *sorted((ROOT / "docs").glob("*.md")),
    ROOT / "docs" / "index.html",
]

# Inline Markdown links/images: [text](target "optional title")
MD_LINK = re.compile(r"!?\[[^\]]*\]\(\s*(?:<([^>]+)>|([^\s)]+))(?:\s+[\"'(][^)]*)?\)")
# Reference definitions and uses: [label]: target  /  [text][label]
MD_DEF = re.compile(r"^\s*\[([^\]]+)\]:\s*(\S+)")
MD_REF = re.compile(r"!?\[[^\]]*\]\[([^\]]+)\]")
HTML_ATTR = re.compile(r"(?:href|src)\s*=\s*[\"']([^\"']+)[\"']", re.I)
HTML_ID = re.compile(r"\b(?:id|name)\s*=\s*[\"']([^\"']+)[\"']", re.I)
HEADING = re.compile(r"^\s{0,3}#{1,6}\s+(.*?)\s*#*\s*$")

# GitHub's heading slug: lowercase, drop punctuation except - and _, spaces
# become hyphens. This covers all current docs and the common punctuation cases.
def github_slug(text: str) -> str:
    text = re.sub(r"<[^>]*>", "", text)
    text = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = text.replace("`", "")
    text = text.lower()
    text = re.sub(r"[^\w\s-]", "", text, flags=re.UNICODE)
    text = re.sub(r"\s+", "-", text.strip())
    return text

_anchor_cache: dict[Path, set[str]] = {}

def anchors_for(path: Path) -> set[str]:
    path = path.resolve()
    if path in _anchor_cache:
        return _anchor_cache[path]
    anchors: set[str] = set()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        _anchor_cache[path] = anchors
        return anchors
    if path.suffix.lower() == ".html":
        anchors.update(HTML_ID.findall(text))
    else:
        seen: dict[str, int] = {}
        for line in text.splitlines():
            m = HEADING.match(line)
            if m:
                slug = github_slug(m.group(1))
                n = seen.get(slug, 0)
                seen[slug] = n + 1
                anchors.add(slug if n == 0 else f"{slug}-{n}")
        anchors.update(HTML_ID.findall(text))
    # Hand-written anchors are case sensitive in HTML; GitHub heading anchors are
    # lower-case. Accept the canonical spelling only for fragments we derive.
    _anchor_cache[path] = anchors
    return anchors

def line_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1

def link_targets(text: str, suffix: str):
    """Yield (offset, raw target) for Markdown/HTML links."""
    if suffix.lower() == ".html":
        for m in HTML_ATTR.finditer(text):
            yield m.start(), m.group(1)
        return
    ref_defs: dict[str, str] = {}
    for m in MD_DEF.finditer(text):
        ref_defs[m.group(1).strip().lower()] = m.group(2)
    for m in MD_LINK.finditer(text):
        yield m.start(), m.group(1) or m.group(2)
    for m in MD_REF.finditer(text):
        raw = ref_defs.get(m.group(1).strip().lower())
        if raw:
            yield m.start(), raw

def check_target(found: Path, raw: str, source: Path, line: int) -> bool:
    raw = raw.strip()
    if raw.startswith("<") and raw.endswith(">"):
        raw = raw[1:-1]
    split = urllib.parse.urlsplit(raw)
    if split.scheme or split.netloc:
        # http(s), mailto and all other schemes are outside this checker's job.
        return True
    path_part = urllib.parse.unquote(split.path)
    fragment = urllib.parse.unquote(split.fragment)
    if not path_part:
        target = source
    elif path_part.startswith("/"):
        target = (ROOT / path_part.lstrip("/")).resolve()
    else:
        target = (source.parent / path_part).resolve()
    if not target.exists():
        print(f"{source.relative_to(ROOT)}:{line}: {raw}", file=sys.stderr)
        return False
    if fragment and target.is_file() and target.suffix.lower() in (".md", ".html"):
        if fragment not in anchors_for(target):
            print(f"{source.relative_to(ROOT)}:{line}: {raw}", file=sys.stderr)
            return False
    return True

def main() -> int:
    bad = 0
    for source in TEXT_FILES:
        text = source.read_text(encoding="utf-8", errors="replace")
        for offset, raw in link_targets(text, source.suffix):
            if not check_target(ROOT, raw, source, line_for_offset(text, offset)):
                bad += 1
    return 1 if bad else 0

if __name__ == "__main__":
    raise SystemExit(main())
