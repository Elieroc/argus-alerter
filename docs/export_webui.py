"""Export the Sphinx documentation as JSON for the web UI (web-ui/app/docs-data/).

The web UI renders the documentation itself, in its own theme: this script turns the output of the Sphinx JSON
builder into one `<page>.json` per page (body HTML with internal links rewritten to `/docs/<page>#<id>`, code
blocks with a copy button, tables in a scrolling wrapper), `nav.json` (page tree) and `search.json` (one entry
per heading, for the in-app full-text search).

Usage, from the repository root:
    python docs/export_webui.py [OUT_DIR]          # builds the JSON with Sphinx first
    python docs/export_webui.py OUT_DIR JSON_DIR   # JSON_DIR: an existing `sphinx-build -b json` output
OUT_DIR defaults to web-ui/app/docs-data.
"""

import html
import json
import posixpath
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# (group key, pages in order). A page that is in no group goes to "reference".
GROUPS = [
    ("start", ["index", "elastalert", "running_elastalert", "flags", "configuration"]),
    ("rules", ["ruletypes", "sigma", "alerts", "enhancements"]),
    ("interfaces", ["web_ui", "mobile", "api"]),
    ("reference", ["differences", "logging", "advanced", "extending", "elastalert_status", "elasticsearch_security_privileges"]),
    ("recipes", ["recipes/faq", "recipes/writing_filters", "recipes/exposing_rule_metrics", "recipes/signing_requests"]),
]

# One line per page, for the cards of the home page.
DESC = {
    "elastalert": "What Argus Alerter is, how it works and what it adds to ElastAlert 2.",
    "running_elastalert": "Docker image, release build, first run and testing a rule.",
    "flags": "Command line flags of the daemon and its subcommands.",
    "configuration": "config.yaml: Elasticsearch connection, writeback, defaults, notifications.",
    "ruletypes": "Every rule type and every option: frequency, spike, correlation, new_term, Sigma, filters...",
    "sigma": "Native Sigma rules, correlations, filters and pipelines.",
    "alerts": "The 44 alerters: email, Slack, Teams, webhooks, PagerDuty, Jira and the alert text.",
    "enhancements": "Match enhancements: top counts, full documents, LLM triage, MITRE ATT&CK.",
    "web_ui": "Install and use the web interface.",
    "mobile": "The Android app.",
    "api": "The web API (/api/v1): routes, authentication, examples.",
    "differences": "What is new, what behaves differently and what is not supported compared with ElastAlert 2.",
    "logging": "Log format and levels.",
    "advanced": "Further topics for advanced users.",
    "extending": "Custom rule types and alerters: what is supported.",
    "elastalert_status": "The writeback indices and what each document holds.",
    "elasticsearch_security_privileges": "The Elasticsearch privileges the daemon needs.",
    "recipes/faq": "Frequently asked questions.",
    "recipes/writing_filters": "How to write the filter of a rule.",
    "recipes/exposing_rule_metrics": "Prometheus metrics per rule.",
    "recipes/signing_requests": "Amazon OpenSearch: signed requests.",
}

HEADING = re.compile(r'<section id="([^"]+)">(?:\s*<span id="[^"]+"></span>)*\s*<h([1-6])>(.*?)<a class="headerlink"', re.S)
HREF = re.compile(r'(<a\b[^>]*?\bhref=")([^"]*)(")')
TAG = re.compile(r"<[^>]+>")


def text_of(fragment: str) -> str:
    return " ".join(html.unescape(TAG.sub(" ", fragment)).split())


def doc_href(page: str, href: str, known: set[str]) -> str | None:
    """The in-app URL of an internal Sphinx link, or None when the target is not exported."""
    path, _, frag = href.partition("#")
    # The JSON builder writes directory-style links: `../sigma/#sigma`, relative to `<page>/` (`index` is the root).
    base = "" if page == "index" else page + "/"
    target = posixpath.normpath(posixpath.join(base, path)).strip("/") if path else page
    if target in ("", "."):
        target = "index"
    if target not in known:
        return None
    return "/docs" + ("" if target == "index" else "/" + target) + ("#" + frag if frag else "")


def rewrite(page: str, body: str, known: set[str]) -> str:
    def link(m: re.Match) -> str:
        href = m.group(2)
        if re.match(r"^[a-z][a-z0-9+.-]*:", href):
            return f'{m.group(1)}{href}" target="_blank" rel="noopener noreferrer{m.group(3)}'
        new = doc_href(page, href, known)
        return f'{m.group(1)}{new or href}{m.group(3)} data-doc="1"' if new else m.group(0)

    body = HREF.sub(link, body)
    body = re.sub(r"<table\b", '<div class="doc-table"><table', body)
    body = body.replace("</table>", "</table></div>")
    # Copy button and language tag on each code block.
    def code(m: re.Match) -> str:
        lang = m.group(1)
        tag = "" if lang in ("default", "text") else f'<span class="doc-lang">{lang}</span>'
        return f'{m.group(0)}{tag}<button class="doc-copy" type="button" aria-label="Copy"></button>'

    body = re.sub(r'<div class="highlight-(\w+) notranslate">', code, body)
    # The "Indices and tables" section points to Sphinx pages that the web UI does not have, and the toctree of the
    # home page is replaced by cards the web UI builds from nav.json.
    body = re.sub(r'<section id="indices-and-tables">.*?</section>', "", body, flags=re.S)
    return re.sub(r'<p>Contents:</p>\s*<div class="toctree-wrapper.*?</div>', "", body, flags=re.S)


def sections(body: str) -> list[dict]:
    """One entry per heading: id, level, title and the plain text up to the next heading."""
    found = list(HEADING.finditer(body))
    out = []
    for i, m in enumerate(found):
        end = found[i + 1].start() if i + 1 < len(found) else len(body)
        start = body.find("</h", m.end())
        out.append({"a": m.group(1), "l": int(m.group(2)), "t": text_of(m.group(3)), "x": text_of(body[start:end]) if start >= 0 else ""})
    return out


def main(out: Path, src: Path) -> None:
    pages = {}
    for f in sorted(src.rglob("*.fjson")):
        d = json.loads(f.read_text(encoding="utf-8"))
        if d.get("body"):
            pages[d["current_page_name"]] = d
    known = set(pages)
    order = []
    for group, names in GROUPS:
        order += [(group, n) for n in names if n in pages]
    order += [("reference", n) for n in sorted(known - {n for _, n in order})]

    out.mkdir(parents=True, exist_ok=True)
    for f in out.glob("*.json"):
        f.unlink()
    nav, search = [], []
    nav_title = lambda n: "Overview" if n == "index" else text_of(pages[n]["title"])
    for i, (group, name) in enumerate(order):
        d = pages[name]
        body = rewrite(name, d["body"], known)
        secs = sections(body)
        title = "Overview" if name == "index" else text_of(d["title"])
        toc = [{"id": s["a"], "t": s["t"], "l": s["l"]} for s in secs if s["l"] in (2, 3)]
        prev, nxt = (order[i - 1][1] if i else None), (order[i + 1][1] if i + 1 < len(order) else None)
        nav.append({"name": name, "title": title, "group": group, "desc": DESC.get(name, ""), "toc": [t for t in toc if t["l"] == 2]})
        page = {"name": name, "title": title, "html": body, "toc": toc,
                "prev": prev and {"name": prev, "title": nav_title(prev)},
                "next": nxt and {"name": nxt, "title": nav_title(nxt)}}
        (out / (name.replace("/", "_") + ".json")).write_text(json.dumps(page, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        search += [{"p": name, "a": s["a"], "t": s["t"], "x": s["x"], "pt": title} for s in secs]
    (out / "nav.json").write_text(json.dumps(nav, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    (out / "search.json").write_text(json.dumps(search, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"{len(nav)} pages, {len(search)} sections -> {out}")


if __name__ == "__main__":
    dest = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "web-ui/app/docs-data"
    if len(sys.argv) > 2:
        main(dest, Path(sys.argv[2]))
    else:
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, "-m", "sphinx", "-q", "-b", "json", str(ROOT / "docs/source"), tmp], check=True)
            main(dest, Path(tmp))
