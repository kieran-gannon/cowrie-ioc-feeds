"""Shared page shell and stylesheet for the static site."""

from .common import escape

CSS = """
    :root {
      color-scheme: light dark;
      --background: #fafaf8;
      --text: #202321;
      --muted: #515953;
      --rule: #dddeda;
      --accent: #245a72;
      font-family: system-ui, sans-serif;
    }

    @media (prefers-color-scheme: dark) {
      :root {
        --background: #181b19;
        --text: #edf0ea;
        --muted: #b4bdb5;
        --rule: #3b433d;
        --accent: #96ccdf;
      }
    }

    *, *::before, *::after { box-sizing: border-box; }
    html { background: var(--background); color: var(--text); }
    body { width: min(calc(100% - 2.5rem), 58rem); margin: 0 auto; line-height: 1.65; }
    a { color: var(--accent); text-decoration-thickness: 1px; text-underline-offset: .2em; }
    a:hover { text-decoration-thickness: 2px; }
    :focus-visible { outline: 2px solid var(--accent); outline-offset: 4px; }
    .skip-link { position: absolute; top: .5rem; left: .5rem; padding: .5rem .75rem;
                 background: var(--background); transform: translateY(-150%); }
    .skip-link:focus { transform: none; }
    nav { display: flex; flex-wrap: wrap; gap: 0 1.25rem; padding-block: 1rem;
           border-bottom: 1px solid var(--rule); font-size: .9375rem; }
    nav a { display: inline-flex; align-items: center; min-height: 2.75rem;
             color: var(--muted); text-decoration: none; }
    nav a:hover { text-decoration: underline; }
    .intro { padding-block: clamp(3rem, 9vw, 5.5rem); }
    section { border-top: 1px solid var(--rule); padding-block: 1.75rem;
               scroll-margin-top: 1.5rem; }
    h1, h2, p { margin: 0; }
    h1 { margin-bottom: 1rem; font-size: clamp(2.5rem, 8vw, 4rem);
          font-weight: 650; letter-spacing: -.045em; line-height: 1.1; }
    h2 { margin-bottom: .5rem; font-size: 1.125rem; font-weight: 650; line-height: 1.35; }
    h3 { margin: 1rem 0 .35rem; font-size: 1rem; font-weight: 650; }
    p + p, .table + p { margin-top: .75rem; }
    .intro p { font-size: 1.0625rem; }
    .intro p, .meta { color: var(--muted); }
    code, pre, time, .numeric { font-variant-numeric: tabular-nums; }
    code, pre { font-family: ui-monospace, monospace; }
    .table, pre { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; white-space: nowrap; font-size: .9375rem; }
    th, td { padding: .55rem .7rem; border-bottom: 1px solid var(--rule); text-align: left; }
    thead { color: var(--muted); }
    tbody th { font-weight: 500; }
    .numeric { text-align: right; }
    pre { border: 1px solid var(--rule); padding: .75rem; margin: 0; }

    .table { max-width: 100%; -webkit-overflow-scrolling: touch; }

    .reports { list-style: none; margin: .75rem 0 0; padding: 0; }
    .reports li { padding-block: .9rem; border-bottom: 1px solid var(--rule); }
    .reports li:last-child { border-bottom: 0; }
    .reports time { color: var(--muted); font-size: .875rem; }
    .reports a { font-weight: 550; }
    .reports .summary { margin-top: .2rem; color: var(--muted); }

    .report { max-width: 48rem; }
    .report-header { padding-block: 1rem 1.5rem; border-bottom: 1px solid var(--rule);
                     margin-bottom: 1.5rem; }
    .report-header h1 { font-size: clamp(1.9rem, 5.5vw, 2.9rem); margin-bottom: .75rem; }
    .report-header .summary { color: var(--muted); font-size: 1.0625rem; }
    .badge { display: inline-block; margin-top: .9rem; padding: .15rem .55rem;
             border: 1px solid var(--rule); font-size: .8125rem; color: var(--muted); }
    .report h2 { margin: 2.25rem 0 .5rem; font-size: 1.375rem; }
    .report h3 { margin: 1.5rem 0 .35rem; }
    .report p, .report ul, .report ol, .report blockquote, .report pre,
    .report .table { margin-top: .9rem; }
    .report p, .report li, .report td, .report th { overflow-wrap: anywhere; }
    .report pre { max-width: 100%; }
    .report ul, .report ol { padding-left: 1.4rem; }
    .report li + li { margin-top: .35rem; }
    .report blockquote { margin-left: 0; padding-left: 1rem; border-left: 3px solid var(--rule);
                         color: var(--muted); }
    .report table { white-space: normal; }
    .report code { overflow-wrap: anywhere; }
    .report-footer { margin-top: 2.5rem; padding-top: 1rem; border-top: 1px solid var(--rule); }

    @media (max-width: 480px) {
      body { width: calc(100% - 1.5rem); }
      .report table { font-size: .875rem; }
      .report th, .report td { padding: .45rem .5rem; }
    }
"""


def nav_html(root="", reports=False):
    links = [
        ("Kieran Gannon", "https://kierangannon.net/"),
        ("Feeds", f"{root}#directory"),
    ]
    if reports:
        links.append(("Reports", f"{root}#reports"))
    links += [("Ingestion", f"{root}#ingestion"), ("Methodology", f"{root}#methodology")]
    return "\n".join(f'<a href="{escape(href)}">{escape(label)}</a>' for label, href in links)


def document(*, title, canonical, root, body, reports=False):
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="canonical" href="{escape(canonical)}">
<link rel="stylesheet" href="{root}style.css">
<title>{escape(title)}</title>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to content</a>
<header>
<nav aria-label="Main navigation">
{nav_html(root, reports)}
</nav>
</header>
<main id="main-content" tabindex="-1">
{body}
</main>
</body>
</html>
"""


def write_css(out_dir):
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "style.css").write_text(CSS.lstrip(), encoding="utf-8", newline="\n")
