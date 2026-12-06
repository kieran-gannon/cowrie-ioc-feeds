"""Load daily reports from Markdown and render them as static pages."""
import hashlib
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from markdown_it import MarkdownIt

from .common import escape, site_url
from .theme import document

MAX_REPORT = 256 * 1024
MAX_TITLE = 160
MAX_SUMMARY = 280
DATE_FILE = re.compile(r"(\d{4}-\d{2}-\d{2})\.md$")


class BuildError(ValueError):
    pass


@dataclass(frozen=True)
class Report:
    date: str
    title: str
    summary: str
    generator: str
    reviewed: bool
    body: str
    raw: bytes


def _text(value, field, maximum):
    if not isinstance(value, str) or not value.strip():
        raise BuildError(f"missing {field}")
    value = value.strip()
    if len(value) > maximum:
        raise BuildError(f"{field} exceeds {maximum} chars")
    if any(ord(c) < 32 for c in value):
        raise BuildError(f"invalid {field}")
    return value


def _split(text):
    if not text.startswith("---\n"):
        raise BuildError("report must start with front matter")
    end = text.find("\n---", 4)
    if end == -1:
        raise BuildError("unclosed front matter")
    meta = yaml.safe_load(text[4:end])
    if not isinstance(meta, dict):
        raise BuildError("front matter must be a mapping")
    body = text[end + 4:]
    if body.startswith("\n"):
        body = body[1:]
    return meta, body


def load(reports_dir: Path) -> list[Report]:
    if not reports_dir.is_dir():
        return []
    reports = []
    for path in sorted(reports_dir.glob("*.md"), reverse=True):
        match = DATE_FILE.fullmatch(path.name)
        if not match:
            continue
        if path.is_symlink() or not path.is_file():
            raise BuildError(f"{path.name}: not a regular file")
        raw = path.read_bytes()
        if len(raw) > MAX_REPORT:
            raise BuildError(f"{path.name}: exceeds {MAX_REPORT} bytes")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise BuildError(f"{path.name}: not UTF-8") from exc
        meta, body = _split(text)
        day = match.group(1)
        declared = meta.get("date")
        if declared is None:
            raise BuildError(f"{path.name}: missing date")
        declared = declared.isoformat() if hasattr(declared, "isoformat") else str(declared)
        if declared != day:
            raise BuildError(f"{path.name}: front matter date must match filename")
        reviewed = meta.get("reviewed", False)
        if not isinstance(reviewed, bool):
            raise BuildError(f"{path.name}: reviewed must be a boolean")
        generator = meta.get("generator") or ""
        if not isinstance(generator, str):
            raise BuildError(f"{path.name}: generator must be a string")
        reports.append(Report(
            date=day,
            title=_text(meta.get("title"), "title", MAX_TITLE),
            summary=_text(meta.get("summary"), "summary", MAX_SUMMARY),
            generator=generator.strip(),
            reviewed=reviewed,
            body=body,
            raw=raw,
        ))
    return reports


def _slug(text):
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "section"


def body_html(report: Report) -> str:
    parser = MarkdownIt("commonmark", {"html": False, "linkify": False}).enable("table")
    tokens = parser.parse(report.body)
    anchors = set()
    for index, token in enumerate(tokens):
        if token.type == "heading_open":
            inline = tokens[index + 1] if index + 1 < len(tokens) else None
            slug = _slug(inline.content if inline is not None else "")
            candidate, suffix = slug, 2
            while candidate in anchors:
                candidate = f"{slug}-{suffix}"
                suffix += 1
            anchors.add(candidate)
            token.attrSet("id", candidate)
        for child in token.children or []:
            if child.type == "image":
                raise BuildError(f"{report.date}: images are not allowed")
            if child.type != "link_open":
                continue
            href = str(child.attrGet("href") or "")
            part = urlsplit(href)
            if part.scheme and part.scheme not in {"http", "https", "mailto"}:
                raise BuildError(f"{report.date}: unsupported link scheme")
            if part.scheme in {"http", "https"}:
                child.attrSet("target", "_blank")
                child.attrSet("rel", "noopener noreferrer")
    html = parser.renderer.render(tokens, parser.options, {})
    # The page footer repeats the draft's closing attribution; drop the body
    # copy so the rendered report does not print the same credit twice.
    html = re.sub(
        r"\s*(?:<hr\s*/?>\s*)?<p>Drafted by Hermes Agent\b[^<]*</p>\s*$",
        "\n", html, flags=re.S,
    )
    # Wrap each table so wide tables scroll inside the article instead of
    # widening the page on a phone.
    parts = html.split("<table>")
    wrapped = parts[0]
    for index, part in enumerate(parts[1:], 1):
        wrapped += (f'<div class="table" tabindex="0" role="region" '
                    f'aria-label="Report table {index}"><table>')
        wrapped += part.replace("</table>", "</table></div>", 1)
    return wrapped


def _list_items(reports, *, root):
    items = []
    for report in reports:
        items.append(
            f'<li><time datetime="{escape(report.date)}">{escape(report.date)}</time> '
            f'<a href="{escape(root)}{escape(report.date)}.html">{escape(report.title)}</a>'
            f'<p class="summary">{escape(report.summary)}</p></li>'
        )
    return "\n".join(items)


def render_pages(reports, out_dir: Path, base=None) -> list[dict]:
    base = site_url(base)
    pages = out_dir / "reports"
    pages.mkdir(parents=True, exist_ok=True)
    entries = []
    for report in reports:
        article = f"""<article class="report">
<header class="report-header">
<p class="meta"><time datetime="{escape(report.date)}">{escape(report.date)}</time> · Daily Cowrie report</p>
<h1>{escape(report.title)}</h1>
<p class="summary">{escape(report.summary)}</p>
{('<p class="badge">Human-reviewed</p>' if report.reviewed else '<p class="badge">Made by Hermes Agent · DeepSeek V4.1 Flash · not human-reviewed</p>')}
</header>
{body_html(report)}
<footer class="report-footer meta">
<p>Written by Hermes Agent (DeepSeek V4.1 Flash) from deterministic metrics.</p>
<p><a href="../#reports">All reports</a> · <a href="../">Feed index</a></p>
</footer>
</article>
"""
        (pages / f"{report.date}.html").write_text(
            document(title=f"{report.title} · Honeypot IOC Feeds",
                     canonical=f"{base}/reports/{report.date}.html",
                     root="../", body=article, reports=True),
            encoding="utf-8", newline="\n",
        )
        entries.append({
            "date": report.date,
            "title": report.title,
            "summary": report.summary,
            "path": f"reports/{report.date}.html",
            "source_path": f"reports/{report.date}.md",
            "bytes": len(report.raw),
            "sha256": hashlib.sha256(report.raw).hexdigest(),
        })

    items = _list_items(reports, root="")
    listing = (f'<ul class="reports">\n{items}\n</ul>' if items
               else "<p>No reports published yet.</p>")
    body = f"""<header class="intro">
<h1>Daily Reports</h1>
<p>Written by Hermes Agent (DeepSeek V4.1 Flash) from the same sensor logs as the feeds. Every count is reproducible from the captured evidence; the prose is not human-reviewed.</p>
</header>
<section aria-labelledby="archive">
<h2 id="archive">Archive</h2>
{listing}
</section>
"""
    (pages / "index.html").write_text(
        document(title="Daily Reports · Honeypot IOC Feeds", canonical=f"{base}/reports/",
                 root="../", body=body, reports=True),
        encoding="utf-8", newline="\n",
    )
    return entries
