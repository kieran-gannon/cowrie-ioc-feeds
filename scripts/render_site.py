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
:root{{color-scheme:dark;background:#0c0d0f;color:#e5e7eb;font:16px/1.55 system-ui,sans-serif}}
body{{margin:0}} main{{max-width:70rem;margin:auto;padding:clamp(1rem,5vw,3rem)}}
header,section{{border-bottom:1px solid #23262c;padding-bottom:1.5rem;margin-bottom:1.5rem}}
h1,h2,h3,p{{margin:.45em 0}} h1{{font-size:clamp(1.85rem,5vw,2.75rem);line-height:1.2}}
h2{{font-size:1.25rem}} h3{{font-size:1rem}} a{{color:inherit;text-underline-offset:.18em}}
a:hover,a:focus-visible,time{{color:#e59a3c}} .meta{{color:#aeb5bf}} .numeric{{text-align:right}}
code,pre,time,td{{font-variant-numeric:tabular-nums}} code,pre{{font-family:ui-monospace,monospace}}
.table{{overflow-x:auto}} table{{width:100%;border-collapse:collapse;white-space:nowrap}}
th,td{{padding:.55rem .7rem;border-bottom:1px solid #23262c;text-align:left}}
thead,pre{{background:#121418}} tbody th{{font-weight:500}}
pre{{border:1px solid #23262c;padding:.75rem;overflow:auto;margin:.4rem 0 1rem}}
</style>
</head>
<body><main>
<header>
<h1>Cowrie IOC Feeds</h1>
<p>{region} · Cowrie Hybrid SSH + Ollama/Docker Decoys</p>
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
<section>
<h2>Ingestion Examples</h2>
<h3>curl</h3><pre><code>{curl}</code></pre>
<h3>pfSense pfBlockerNG</h3><pre><code>{pfsense}</code></pre>
<h3>jq</h3><pre><code>{jq}</code></pre>
</section>
<section>
<h2>Methodology &amp; Hygiene</h2>
<p>Feeds use closed UTC days. The pipeline excludes loopback and other non-global addresses, the sensor’s own address, validation sessions, and configured benign scanner ranges.</p>
<p>IP indicators age out after 30 days. The 24-hour and seven-day blocklists require qualifying activity within their respective windows. Observed file hashes are retained permanently.</p>
<p>Hashes identify observed file transfers. MalwareBazaar results indicate whether a hash is known to that service.</p>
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
