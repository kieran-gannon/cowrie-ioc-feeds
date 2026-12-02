"""Render a script-free GitHub Pages directory from the manifest."""
import argparse
import json
import os
import re
from pathlib import Path

from .common import escape, site_url


def render(manifest, output, base=None):
    base = site_url(base or manifest.get("site_base_url"))
    repo = os.getenv("GITHUB_REPOSITORY", "kieran-gannon/cowrie-ioc-feeds")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise ValueError("invalid GitHub repository name")
    rows = []
    for feed in manifest["feeds"]:
        name, path, digest = feed["name"], feed["path"], feed["sha256"]
        if path != f"feeds/{name}" or not re.fullmatch(r"[a-z0-9-]+\.(?:txt|json|csv)", name):
            raise ValueError("invalid feed path")
        rows.append(
            f'<tr><th scope="row"><a href="{escape(path)}">{escape(name)}</a></th>'
            f'<td>{escape(feed["format"])}</td><td>{escape(feed["ttl"])}</td>'
            f'<td class="numeric">{escape(feed["count"])}</td>'
            f'<td><code title="{escape(digest)}">{escape(digest[:12])}…</code></td></tr>'
        )
    table = "\n".join(rows)
    updated = escape(manifest["generated_at_utc"])
    latest = escape(manifest["latest_utc_date"])
    region = escape(manifest["sensor_region"])
    hygiene = manifest["hygiene_summary"]
    counts = escape(f'{hygiene["raw_events"]:,} raw events · {hygiene["excluded_noise"]:,} noise events excluded · '
                    f'{hygiene["excluded_benign_scanners"]:,} benign scanner events excluded · '
                    f'{hygiene.get("parse_errors", 0):,} parse errors')
    blocklist = f"{base}/feeds/high-confidence-ips-7d.txt"
    curl = escape(f"curl --fail --silent --show-error '{blocklist}' | awk '!/^#/ && NF'")
    pfsense = escape(f"pfBlockerNG → IP → IPv4 or IPv6 → Add feed\nFormat: Auto\nSource: {blocklist}\nChoose the address family and update the feed.")
    jq = escape(f"curl -fsS '{base}/feeds/malware-hashes.json' |\n  jq -r '.items[] | select(.mb_status == \"found\") | .sha256'")
    issues = escape(f"https://github.com/{repo}/issues")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="canonical" href="{escape(base)}/">
<title>Cowrie IOC Feeds</title>
<style>
    :root {{
      color-scheme: light dark;
      --background: #fafaf8;
      --text: #202321;
      --muted: #515953;
      --rule: #dddeda;
      --accent: #245a72;
      font-family: system-ui, sans-serif;
    }}

    @media (prefers-color-scheme: dark) {{
      :root {{
        --background: #181b19;
        --text: #edf0ea;
        --muted: #b4bdb5;
        --rule: #3b433d;
        --accent: #96ccdf;
      }}
    }}

    *, *::before, *::after {{ box-sizing: border-box; }}
    html {{ background: var(--background); color: var(--text); }}
    body {{ width: min(calc(100% - 2.5rem), 58rem); margin: 0 auto; line-height: 1.65; }}
    a {{ color: var(--accent); text-decoration-thickness: 1px; text-underline-offset: .2em; }}
    a:hover {{ text-decoration-thickness: 2px; }}
    :focus-visible {{ outline: 2px solid var(--accent); outline-offset: 4px; }}
    .skip-link {{ position: absolute; top: .5rem; left: .5rem; padding: .5rem .75rem;
                 background: var(--background); transform: translateY(-150%); }}
    .skip-link:focus {{ transform: none; }}
    nav {{ display: flex; flex-wrap: wrap; gap: 0 1.25rem; padding-block: 1rem;
           border-bottom: 1px solid var(--rule); font-size: .9375rem; }}
    nav a {{ display: inline-flex; align-items: center; min-height: 2.75rem;
             color: var(--muted); text-decoration: none; }}
    nav a:hover {{ text-decoration: underline; }}
    .intro {{ padding-block: clamp(3rem, 9vw, 5.5rem); }}
    section {{ border-top: 1px solid var(--rule); padding-block: 1.75rem;
               scroll-margin-top: 1.5rem; }}
    h1, h2, p {{ margin: 0; }}
    h1 {{ margin-bottom: 1rem; font-size: clamp(2.5rem, 8vw, 4rem);
          font-weight: 650; letter-spacing: -.045em; line-height: 1.1; }}
    h2 {{ margin-bottom: .5rem; font-size: 1.125rem; font-weight: 650; line-height: 1.35; }}
    h3 {{ margin: 1rem 0 .35rem; font-size: 1rem; font-weight: 650; }}
    p + p, .table + p {{ margin-top: .75rem; }}
    .intro p {{ font-size: 1.0625rem; }}
    .intro p, .meta {{ color: var(--muted); }}
    code, pre, time, .numeric {{ font-variant-numeric: tabular-nums; }}
    code, pre {{ font-family: ui-monospace, monospace; }}
    .table, pre {{ overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; white-space: nowrap; font-size: .9375rem; }}
    th, td {{ padding: .55rem .7rem; border-bottom: 1px solid var(--rule); text-align: left; }}
    thead {{ color: var(--muted); }}
    tbody th {{ font-weight: 500; }}
    .numeric {{ text-align: right; }}
    pre {{ border: 1px solid var(--rule); padding: .75rem; margin: 0; }}
</style>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to content</a>
<header>
<nav aria-label="Main navigation">
<a href="https://kierangannon.net/">Kieran Gannon</a>
<a href="#directory">Feeds</a>
<a href="#ingestion">Ingestion</a>
<a href="#methodology">Methodology</a>
</nav>
</header>
<main id="main-content" tabindex="-1">
<header class="intro">
<h1>Cowrie IOC Feeds</h1>
<p>{region} · Cowrie SSH and Docker API decoys in both regions · Ollama in Singapore</p>
<p class="meta">Last updated <time datetime="{updated}">{updated}</time> · Latest closed UTC date <time datetime="{latest}">{latest}</time></p>
</header>
<section aria-labelledby="directory">
<h2 id="directory">Feed Directory</h2>
<div class="table" tabindex="0" role="region" aria-label="Feed Directory">
<table>
<thead><tr><th scope="col">Filename</th><th scope="col">Format</th><th scope="col">TTL</th><th scope="col" class="numeric">Entries</th><th scope="col">SHA-256</th></tr></thead>
<tbody>{table}</tbody>
</table>
</div>
<p><a href="feeds/manifest.json">Download manifest.json</a></p>
</section>
<section id="ingestion">
<h2>Ingestion Examples</h2>
<h3>curl</h3><pre><code>{curl}</code></pre>
<h3>pfSense pfBlockerNG</h3><pre><code>{pfsense}</code></pre>
<h3>jq</h3><pre><code>{jq}</code></pre>
</section>
<section id="methodology">
<h2>Methodology &amp; Hygiene</h2>
<p>Singapore’s SSH sensor presents a Debian staging server with an NVIDIA Tesla T4. New York’s SSH sensor presents a general-purpose Debian build server. Both SSH sensors contribute to the same feeds. The public Docker feed uses Singapore’s observations.</p>
<p>Feeds use closed UTC days. The pipeline excludes loopback and other non-global addresses, the sensors’ own addresses, validation sessions, and configured benign scanner ranges.</p>
<p>IP indicators age out after 30 days. The 24-hour and seven-day blocklists require qualifying activity within their respective windows. Observed file hashes are retained permanently.</p>
<p>Hashes identify observed file transfers. Transfers marked incomplete are excluded from the hash feed. MalwareBazaar results indicate whether a hash is known to that service.</p>
<p class="meta">{counts}</p>
<p><a href="{issues}">Request false-positive removal on GitHub Issues</a></p>
</section>
</main></body>
</html>
""", encoding="utf-8", newline="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=Path("dist/feeds/manifest.json"))
    parser.add_argument("--out-file", type=Path, default=Path("dist/index.html"))
    parser.add_argument("--base-url")
    args = parser.parse_args()
    render(json.loads(args.manifest.read_text(encoding="utf-8")), args.out_file, args.base_url)


if __name__ == "__main__":
    main()
