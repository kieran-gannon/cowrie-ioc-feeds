import hashlib
import json

import pytest

from scripts.export_feeds import validate
from scripts.render_reports import BuildError, load, render_pages
from scripts.render_site import render

BASE = "https://example.test/cowrie"


def write_report(directory, day="2026-12-01", *, title="Test report",
                 summary="A short summary.", body="## Key judgments\n\n1. Item [1].",
                 reviewed=False, date=None):
    text = (
        "---\n"
        f'title: "{title}"\n'
        f"date: {date or day}\n"
        f'summary: "{summary}"\n'
        'generator: "Hermes (test)"\n'
        f"reviewed: {str(reviewed).lower()}\n"
        "---\n\n"
        f"{body}\n"
    )
    path = directory / f"{day}.md"
    path.write_text(text, encoding="utf-8")
    return path


def manifest(entries):
    return {
        "generated_at_utc": "2026-12-02T00:15:00Z",
        "latest_utc_date": "2026-12-01",
        "sensor_region": "Singapore",
        "site_base_url": BASE,
        "hygiene_summary": {"raw_events": 10, "excluded_noise": 1,
                            "excluded_benign_scanners": 2, "parse_errors": 0},
        "feeds": [{"name": "hassh-7d.json", "path": "feeds/hassh-7d.json",
                   "format": "json", "ttl": "7d", "count": 0, "sha256": "a" * 64}],
        "reports": entries,
    }


def test_frontmatter_required(tmp_path):
    directory = tmp_path / "reports"
    directory.mkdir()
    write_report(directory, title="")
    with pytest.raises(BuildError):
        load(directory)

    write_report(directory)
    path = directory / "2026-12-01.md"
    path.write_text(path.read_text().replace("date: 2026-12-01", "date: 2026-11-30"))
    with pytest.raises(BuildError):
        load(directory)


def test_body_escapes_html(tmp_path):
    directory = tmp_path / "reports"
    directory.mkdir()
    write_report(directory, body="## Heading\n\n<script>alert(1)</script>")
    entries = render_pages(load(directory), tmp_path / "dist", BASE)
    page = (tmp_path / "dist" / entries[0]["path"]).read_text()
    assert "&lt;script&gt;" in page
    assert "<script>" not in page


def test_javascript_link_is_dropped(tmp_path):
    directory = tmp_path / "reports"
    directory.mkdir()
    write_report(directory, body="## Heading\n\n[x](javascript:alert(1))")
    entries = render_pages(load(directory), tmp_path / "dist", BASE)
    page = (tmp_path / "dist" / entries[0]["path"]).read_text()
    assert 'href="javascript:' not in page
    assert "href='javascript:" not in page


def test_pages_and_manifest_hash(tmp_path):
    directory = tmp_path / "reports"
    directory.mkdir()
    source = write_report(directory, title="Outlaw key persistence")
    reports = load(directory)
    entries = render_pages(reports, tmp_path / "dist", BASE)

    entry, = entries
    assert entry["date"] == "2026-12-01"
    assert entry["path"] == "reports/2026-12-01.html"
    assert entry["sha256"] == hashlib.sha256(source.read_bytes()).hexdigest()
    page = tmp_path / "dist" / entry["path"]
    assert page.stat().st_size > 0
    assert "Outlaw key persistence" in page.read_text()


def test_closing_attribution_is_not_duplicated(tmp_path):
    directory = tmp_path / "reports"
    directory.mkdir()
    body = ("## Key judgments\n\n1. Item.\n\n---\n\nDrafted by Hermes Agent (test) from deterministic "
            "metrics; not human-reviewed.")
    write_report(directory, body=body)
    entries = render_pages(load(directory), tmp_path / "dist", BASE)
    page = (tmp_path / "dist" / entries[0]["path"]).read_text()
    assert "Drafted by Hermes Agent" not in page
    assert page.count("Written by Hermes Agent") == 1


def test_report_tables_scroll_inside_the_article(tmp_path):
    directory = tmp_path / "reports"
    directory.mkdir()
    body = "## Heading\n\n| A | B |\n|---|---|\n| 1 | 2 |\n\n| C | D |\n|---|---|\n| 3 | 4 |"
    write_report(directory, body=body)
    entries = render_pages(load(directory), tmp_path / "dist", BASE)
    page = (tmp_path / "dist" / entries[0]["path"]).read_text()
    assert page.count('<div class="table"') == 2
    assert page.count("</table></div>") == 2


def test_external_links_open_safely(tmp_path):
    directory = tmp_path / "reports"
    directory.mkdir()
    write_report(directory, body='## Sources\n\n1. [Advisory](https://example.org/advisory)')
    entries = render_pages(load(directory), tmp_path / "dist", BASE)
    page = (tmp_path / "dist" / entries[0]["path"]).read_text()
    assert ('<a href="https://example.org/advisory" target="_blank" '
            'rel="noopener noreferrer">Advisory</a>') in page


def test_archive_lists_every_report(tmp_path):
    directory = tmp_path / "reports"
    directory.mkdir()
    days = [f"2026-11-{day}" for day in range(24, 31)] + ["2026-12-01"]
    for day in days:
        write_report(directory, day)
    entries = render_pages(load(directory), tmp_path / "dist", BASE)
    archive = (tmp_path / "dist/reports/index.html").read_text()
    assert len(entries) == 8
    for entry in entries:
        assert f'href="{entry["date"]}.html"' in archive


def test_front_page_lists_newest_seven(tmp_path):
    directory = tmp_path / "reports"
    directory.mkdir()
    days = [f"2026-11-{day}" for day in range(24, 31)] + ["2026-12-01"]
    for day in days:
        write_report(directory, day)
    entries = render_pages(load(directory), tmp_path / "dist", BASE)
    index = tmp_path / "dist/index.html"
    render(manifest(entries), index)
    html = index.read_text()
    shown = [entry for entry in entries if f'href="{entry["path"]}"' in html]
    assert len(shown) == 7
    assert entries[-1]["path"] not in html


def test_validate_rejects_missing_page(tmp_path):
    directory = tmp_path / "reports"
    directory.mkdir()
    write_report(directory)
    entries = render_pages(load(directory), tmp_path / "dist", BASE)
    (tmp_path / "dist/feeds").mkdir(parents=True)
    (tmp_path / "dist/feeds/manifest.json").write_text(json.dumps(manifest(entries)))
    render(manifest(entries), tmp_path / "dist/index.html")

    validate(tmp_path / "dist")
    (tmp_path / "dist" / entries[0]["path"]).unlink()
    with pytest.raises(ValueError):
        validate(tmp_path / "dist")


def test_validate_accepts_reports_only_on_the_archive_page(tmp_path):
    directory = tmp_path / "reports"
    directory.mkdir()
    days = [f"2026-11-{day}" for day in range(24, 31)] + ["2026-12-01"]
    for day in days:
        write_report(directory, day)
    entries = render_pages(load(directory), tmp_path / "dist", BASE)
    (tmp_path / "dist/feeds").mkdir(parents=True)
    (tmp_path / "dist/feeds/manifest.json").write_text(json.dumps(manifest(entries)))
    render(manifest(entries), tmp_path / "dist/index.html")

    # The eighth report falls off the seven-item front page; it must still pass.
    validate(tmp_path / "dist")


def test_index_includes_reports_section(tmp_path):
    directory = tmp_path / "reports"
    directory.mkdir()
    write_report(directory)
    entries = render_pages(load(directory), tmp_path / "dist", BASE)
    index = tmp_path / "dist/index.html"
    render(manifest(entries), index)
    html = index.read_text()
    assert html.count('id="reports"') == 1
    assert '<section id="reports" aria-labelledby="reports-heading">' in html
    assert '<h2 id="reports-heading">Daily Reports</h2>' in html
    report_html = (tmp_path / "dist" / entries[0]["path"]).read_text()
    nav = report_html.split("<nav ", 1)[1].split("</nav>", 1)[0]
    assert '<a href="../#reports">Reports</a>' in nav
    assert 'href="#reports"' in html
