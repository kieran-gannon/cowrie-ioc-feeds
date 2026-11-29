# Cowrie IOC Feeds

Rule-based daily IOC feeds from a Singapore Cowrie Hybrid SSH sensor and Ollama and Docker decoys. The GitHub Pages directory lists 11 feeds and an integrity manifest. The workflow runs at 00:15 UTC for the preceding UTC day.

## Input and deployment

1. Keep the Cowrie, Ollama and Docker JSONL exporters pointed at the same **private** Google Drive folder. The pipeline accepts their timestamped gzip batches and date-partitioned files named `cowrie-hybrid-YYYY-MM-DD*.jsonl[.gz]`, `ollama-decoy-YYYY-MM-DD*.jsonl[.gz]` and `docker-decoy-YYYY-MM-DD*.jsonl[.gz]`. For timestamped batches it reads the target and following UTC day, then filters on event timestamps.
2. Enable the Google Drive API for a Google OAuth client and obtain an offline refresh token for an identity with access to the export folder and permission to create and update `ioc_state.json`. Use a dedicated automation account with access limited to the private export folder. A token limited to `drive.file` on a separately registered client cannot see existing batches without per-file grants. For unattended listing of the folder via a dedicated automation account, grant the Drive scope to that account and share only the private archive folder with it. Keep the existing exporter credentials on the sensor.
3. Add Actions secrets `DRIVE_FOLDER_ID` and `DRIVE_OAUTH_JSON`. The latter is a JSON object with `client_id`, `client_secret`, and `refresh_token`. Optionally add `MALWAREBAZAAR_AUTH_KEY` for enrichment and set the Actions variable `SITE_BASE_URL` (default `https://kieran-gannon.github.io/cowrie-ioc-feeds`). MalwareBazaar requires an Auth-Key on its public API. The build continues if enrichment is unavailable.
4. In **Settings → Pages**, select **GitHub Actions** as the source. Run **Build IOC feeds** manually to verify the first deployment. Only `dist/` goes to Pages. State and raw logs stay private.

## Local and standalone commands

Python 3.11 or newer is supported.

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python3 -m pytest

python3 -m scripts.build_all --date 2026-11-28 --local-dir /path/to/daily-logs --skip-enrichment
python3 -m http.server --directory dist 8000
```

A local build never calls Drive. Use `--skip-enrichment` to skip all network calls. The default state file is `.work/ioc_state.json`, and the result is in `dist/`. `--dry-run` leaves validated state local without uploading it. CI uses this mode and explicitly uploads state after its validation step.

Each stage supports `--help`.

```sh
python3 -m scripts.fetch_drive --date 2026-11-28 --out-dir .work/logs --state-path .work/ioc_state.json
python3 -m scripts.extract_iocs --date 2026-11-28 --log-dir .work/logs --state-path .work/ioc_state.json
python3 -m scripts.enrich_hashes --state-path .work/ioc_state.json --max-lookups 50
python3 -m scripts.export_feeds --date 2026-11-28 --state-path .work/ioc_state.json
python3 -m scripts.render_site
python3 -m scripts.fetch_drive --upload-state --state-path .work/ioc_state.json
```

## Operational behavior

- Feed windows cover the target UTC day and the preceding calendar days. A high-confidence IP must have a qualifying event in the exported window. Passive traffic alone never extends blocklist eligibility.
- Validation markers suppress the whole Cowrie session across input files for that UTC day. Simulated hybrid commands do not count as observed activity. Raw prompts, credentials and commands are omitted from publication. File digests denote observed transfers. Enrichment is independent evidence.
- The CIDR list is a versioned seed with source notes. Extend it with verified scanner addresses, including reviewed GreyNoise benign results. A policy change requires reprocessing affected dates for the stored evidence to reflect it.
- Corrupt inputs and absent streams are logged. A first run with no logs produces valid empty feeds. On subsequent days, longer windows can still contain valid older indicators. If an export arrives late, rerun that date with `force_reprocess` to replace its contributions, then rerun the latest date to restore the live directory to the latest window.
- IP and HASSH daily contributions age out after 30 and seven closed days respectively. Private daily hash contributions are retained so forced reprocessing can replace prior observations without double-counting. The enrichment cache is permanent. Restore expired historical windows by rebuilding them into a separate fresh state.
- Keep one `ioc_state.json` in the private folder and dedicate it to this workflow. The GitHub Actions concurrency group serializes workflow runs. Coordinate standalone writers so they cannot overwrite a newer state.

Sources: [GitHub Pages custom workflows](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages) and [MalwareBazaar community API](https://bazaar.abuse.ch/api/).

Drive API references: [Search files](https://developers.google.com/workspace/drive/api/guides/search-files), [Upload files](https://developers.google.com/workspace/drive/api/guides/manage-uploads), and [Offline OAuth access](https://developers.google.com/identity/protocols/oauth2/web-server#offline).
