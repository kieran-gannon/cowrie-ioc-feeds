"""Render the GitHub Pages feed directory from the manifest."""
import argparse
import json
import os
import re
from datetime import datetime
from pathlib import Path

from .common import escape, site_url
from .theme import document

REPORT_PATH = re.compile(r"reports/\d{4}-\d{2}-\d{2}\.html")
FRONT_PAGE_REPORTS = 7


def render(manifest, output, base=None, reports=None):
    base = site_url(base or manifest.get("site_base_url"))
    if reports is None:
        reports = manifest.get("reports", ())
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

    report_rows = []
    for report in list(reports)[:FRONT_PAGE_REPORTS]:
        path = report["path"]
        if not REPORT_PATH.fullmatch(path):
            raise ValueError("invalid report path")
        report_rows.append(
            f'<li><time datetime="{escape(report["date"])}">{escape(report["date"])}</time> '
            f'<a href="{escape(path)}">{escape(report["title"])}</a>'
            f'<p class="summary">{escape(report["summary"])}</p></li>'
        )
    report_section = ""
    if report_rows:
        report_section = (
            '<section id="reports" aria-labelledby="reports-heading">\n'
            '<h2 id="reports-heading">Daily Reports</h2>\n'
            '<p class="meta">Written by Hermes Agent (DeepSeek V4.1 Flash) from the same sensor logs. Newest first.</p>\n'
            f'<ul class="reports">\n{chr(10).join(report_rows)}\n</ul>\n'
            '<p><a href="reports/">All reports</a></p>\n'
            '</section>\n'
        )

    updated = escape(manifest["generated_at_utc"])
    updated_text = datetime.fromisoformat(manifest["generated_at_utc"]).strftime("%Y-%m-%d %H:%M:%S UTC")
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

    body = f"""<header class="intro">
<h1>Honeypot IOC Feeds</h1>
<p>{region} · Singapore AI inference node · New York AI development workstation</p>
<p class="meta">Data through <time datetime="{latest}">{latest}</time> (00:00–23:59 UTC)</p>
<p class="meta">Last rebuilt <time id="last-rebuilt" datetime="{updated}" title="{updated}">{updated_text}</time></p>
<p>Daily feeds cover 00:00–23:59 UTC of the previous UTC day. The primary rebuild is scheduled for <span data-utc-time="00:15">00:15 UTC</span>, with a fallback at <span data-utc-time="02:30">02:30 UTC</span> for late log exports or GitHub Actions delays.</p>
</header>
<script>
(() => {{
  try {{
    const locale = navigator.language;
    const clock = {{ hour: "numeric", minute: "2-digit", timeZoneName: "short" }};
    const localTime = new Intl.DateTimeFormat(locale, clock);
    const localDateTime = new Intl.DateTimeFormat(locale, {{
      ...clock, year: "numeric", month: "short", day: "numeric", second: "2-digit",
    }});
    const rebuilt = document.getElementById("last-rebuilt");
    const rebuiltText = localDateTime.format(new Date(rebuilt.dateTime));
    const utcToday = new Date().toISOString().slice(0, 10);
    const schedule = Array.from(document.querySelectorAll("[data-utc-time]"), (element) => {{
      const utcTime = element.dataset.utcTime;
      const local = localTime.format(new Date(utcToday + "T" + utcTime + ":00Z"));
      return [element, local + " (" + element.textContent + ")"];
    }});
    rebuilt.textContent = rebuiltText;
    for (const [element, label] of schedule) {{
      element.textContent = label;
    }}
  }} catch {{
    // The server-rendered UTC labels remain available.
  }}
}})();
</script>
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
{report_section}<section id="ingestion">
<h2>Ingestion Examples</h2>
<h3>curl</h3><pre><code>{curl}</code></pre>
<h3>pfSense pfBlockerNG</h3><pre><code>{pfsense}</code></pre>
<h3>jq</h3><pre><code>{jq}</code></pre>
</section>
<section id="methodology">
<h2>Methodology &amp; Hygiene</h2>
<p>Singapore emulates an Ubuntu AI inference node with an NVIDIA A100 80 GB, alongside Docker, Redis, Ollama, an OpenAI-compatible API, and a Ray Dashboard decoy. Its simulated model catalog advertises Qwen4, Qwen3.8, Gemma 4, and Kimi K3.1 Pro via an Ollama Cloud tag. New York emulates a self-hosted Ubuntu AI development workstation with an NVIDIA RTX 4090, an OpenClaw gateway decoy, and a Galah-backed Open WebUI decoy. Verified OpenClaw payload captures can contribute to the shared feeds through the existing NYC receipt stream. Both SSH sensors contribute to the same feeds. The public Docker feed uses Singapore’s observations.</p>
<p>Feeds use closed UTC days. The pipeline excludes loopback and other non-global addresses, the sensors’ own addresses, validation sessions, and configured benign scanner ranges.</p>
<p>IP indicators age out after 30 days. The 24-hour and seven-day blocklists require qualifying activity within their respective windows. Redis <code>PING</code>, <code>INFO</code>, and <code>AUTH</code> sweeps do not qualify. Redis IPs require a verified inline capture or a clear exploit or persistence sequence. Observed file hashes are retained permanently.</p>
<h3 id="ai-feed-rules">AI feed classification</h3>
<p>AI IP and URL feeds cover seven closed UTC days. Verified AI hashes are retained across days. JSON entries include first and last observation times, sensor regions, and decoy surfaces.</p>
<dl>
<dt><code>llmjacking-active-ips</code></dt>
<dd>POST requests to <code>/api/generate</code>, <code>/api/chat</code>, <code>/v1/chat/completions</code>, <code>/v1/responses</code>, or <code>/v1/completions</code> on supported AI surfaces. Model discovery is excluded. Rejected and rate-limited inference requests can qualify.</dd>
<dt><code>agentjacking-openclaw-ips</code></dt>
<dd>OpenClaw WebSocket JSON frames with an RPC method, POST requests to <code>/tools/invoke</code>, HTTP requests or upgrade handshakes with a <code>token</code> or <code>gatewayUrl</code> query key, or Open WebUI auth POSTs under <code>/api/v1/auths/</code>. A bare handshake does not qualify.</dd>
<dt><code>ray-rce-ips</code></dt>
<dd>POST requests to <code>/api/jobs/</code> with a nonempty logged entrypoint. The decoy records submissions without executing them.</dd>
<dt><code>ai-infra-scanners</code></dt>
<dd>Requests to the monitored AI surfaces, including ordinary browsing, model discovery, health checks, and WebSocket traffic. Use this feed for monitoring.</dd>
<dt><code>canary-triggers-ips</code></dt>
<dd>Validated Singapore canary callbacks from a sanitized archive. Generic HTTPS traffic does not qualify. Singapore’s callback exporter is live. Eligible callbacks appear after the next closed UTC day build. The feed is empty until the first eligible callback arrives.</dd>
<dt><code>ai-payload-urls</code></dt>
<dd>Defanged URLs tied to successful capture receipts attributed to Ray, OpenClaw, Galah Open WebUI, Docker, or Redis. Failed fetches and inline captures without a URL do not qualify.</dd>
<dt><code>ai-sha256</code></dt>
<dd>Verified capture hashes from those surfaces, including Redis inline captures and stage-two receipts with recognized surface attribution. MalwareBazaar status is enrichment.</dd>
</dl>
<p>Requests and sessions can qualify for multiple feeds. These observations do not establish successful inference, authentication, command execution, or compromise.</p>
<p>Redis downloader URLs in <code>payload-delivery-7d</code> are attributed to <code>redis-decoy</code> and marked <code>attempted</code>.</p>
<p>Hashes identify observed file transfers and verified payload captures (including Cowrie, Galah, and Singapore Redis inline captures), with provenance recorded in <code>source_types</code>. Transfers marked incomplete are excluded from the hash feed. MalwareBazaar results indicate whether a hash is known to that service.</p>
<p class="meta">{counts}</p>
<p><a href="{issues}">Request false-positive removal on GitHub Issues</a></p>
</section>
"""
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        document(title="Honeypot IOC Feeds", canonical=f"{base}/", root="", body=body,
                 reports=bool(report_rows)),
        encoding="utf-8", newline="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=Path("dist/feeds/manifest.json"))
    parser.add_argument("--out-file", type=Path, default=Path("dist/index.html"))
    parser.add_argument("--base-url")
    args = parser.parse_args()
    render(json.loads(args.manifest.read_text(encoding="utf-8")), args.out_file, args.base_url)


if __name__ == "__main__":
    main()
