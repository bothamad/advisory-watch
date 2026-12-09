<div align="center">

<img src="docs/images/icon.svg" alt="" width="96">

# Advisory Watch

**One dashboard for the security advisories that hit the software you actually run.**

CISA KEV, NVD, vendor bulletins, exploit news and new versions, grouped by CVE, scored with EPSS and ranked
CRITICAL / HIGH / INFO, with the reason shown. One Docker container, nothing to sign up for.

[![Live demo](https://img.shields.io/badge/live%20demo-open-ef4444?style=for-the-badge)](https://demoadvisory.penguhosting.co.za)
[![CI](https://img.shields.io/github/actions/workflow/status/bothamad/advisory-watch/ci.yml?branch=main&label=tests&style=for-the-badge)](https://github.com/bothamad/advisory-watch/actions/workflows/ci.yml)
![Docker](https://img.shields.io/badge/Docker-one%20container-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)
[![MIT license](https://img.shields.io/badge/license-MIT-555555?style=for-the-badge)](LICENSE)
[![Support on Ko-fi](https://img.shields.io/badge/Ko--fi-Support%20this%20project-FF5E5B?style=for-the-badge&logo=kofi&logoColor=white)](https://ko-fi.com/drquashi)

<img src="docs/images/overview.png" alt="The overview: this week's new and escalated advisories, source health and the watchlist" width="900">

</div>

---

## Why this exists

If you look after a handful of machines, you have a short list of software that would really hurt if it
were exploited:
- the remote-access tool;
- the firewall;
- the router;
- the archiver everyone opens email attachments with.

The news about that software is scattered across sources:
- CISA's KEV list says what's being exploited;
- NVD has the CVEs;
- vendors post their own bulletins, with their own ratings;
- security news and researcher blogs often get there first;
- sometimes the only sign of a fix is a new version.

Advisory Watch checks all of those for **your** list of products and puts the results on one page. Every
CVE gets its [EPSS](https://www.first.org/epss/) score (how likely it is to be exploited in the next 30
days) and a KEV check. Each entry is then ranked, with the reason shown next to it, so the two things that
matter today don't get lost among the forty that don't.

It's read-only and self-hosted. It never posts anything anywhere, and it has no telemetry.

## What it checks

| Source | What you get | How often |
|---|---|---|
| **[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)** | Known exploited vulnerabilities for your products, with CISA's due date and whether ransomware uses it | 30 min |
| **[NVD](https://nvd.nist.gov/developers/vulnerabilities)** | New and changed CVEs that match your keywords, with CVSS | 2 h |
| **Vendor bulletins** | TeamViewer's security bulletins, with the vendor's own priority | 2 h |
| **News and researchers** | BleepingComputer, The Hacker News, Huntress, watchTowr Labs, or any RSS/Atom feed you add. Only items that mention your products are kept | 30 min |
| **[winget](https://github.com/microsoft/winget-pkgs)** | New versions of the products you install, because vendors often ship a fix first and explain it later | 6 h |
| **[EPSS](https://www.first.org/epss/)** | Exploit probability for every CVE found | with each CVE |

It ranks each entry like this:

| Tier | When |
|---|---|
| 🔴 **CRITICAL** | The CVE is in CISA KEV; or the news says it's exploited in the wild, a zero-day, or has a public exploit; or it would be HIGH and its EPSS is 0.5 or more |
| 🟠 **HIGH** | CVSS 7.0 or more; or the vendor rates it Critical, High or Important; or a new version of a product you flagged as high risk |
| ⚪ **INFO** | Anything else that mentions a product on your list |

## Quick start

You need Docker with the Compose plugin.

```sh
git clone https://github.com/bothamad/advisory-watch.git
cd advisory-watch
cp .env.example .env          # optional: a password, API keys
docker compose up -d --build
```

Open **http://localhost:8080**. The first check starts within a minute and takes a few minutes, because
NVD is rate-limited and every CVE gets an EPSS lookup.

The first run of each source saves what's already out there as **baseline**, so day one isn't a wall of
alerts. Everything after that is **new**. KEV entries for your products added in the last 7 days count as
new straight away; change that with `BACKFILL_DAYS`.

`compose.yml` only listens on `127.0.0.1`. To open it to other machines, do one of these:
- Put it behind your reverse proxy (Traefik, Caddy, nginx).
- Set `DASHBOARD_USER` and `DASHBOARD_PASSWORD` and change the port to `"8080:8080"`.

To update:

```sh
git pull && docker compose up -d --build
```

Your data is in the `advisory-data` volume and survives rebuilds.

### Your own list of products

The built-in list covers:
- remote access: TeamViewer, AnyDesk, ScreenConnect, Splashtop, N-able;
- network gear: MikroTik, Ubiquiti UniFi, Fortinet;
- Windows (KEV only, or it would drown everything else);
- common tools: 7-Zip, WinRAR and Notepad++.

To change it, copy it and edit the copy:

```sh
cp advisories/watchlist.yaml config/watchlist.yaml
```

Your file replaces the built-in one completely. It's re-read every cycle, so you don't need to restart. If
it has a mistake, the dashboard says so.

```yaml
products:
  - name: TeamViewer                 # shown on the dashboard
    aliases: [teamviewer]            # words that mean this product in KEV entries and news
    nvd_keywords: [teamviewer]       # NVD keyword searches
    winget_id: TeamViewer.TeamViewer # winget package IDs to watch for new versions
    high_risk: true                  # a new version counts as HIGH, not INFO
  - name: Microsoft Windows
    aliases: [microsoft windows, windows server]
    sources: [kev]                   # only these sources may match it: kev, nvd, vendor, news, winget

exploit_keywords: ["exploited in the wild", "actively exploited", "zero-day", "public exploit"]

feeds:
  - {name: BleepingComputer, url: "https://www.bleepingcomputer.com/feed/"}
  - {name: Your vendor's blog, url: "https://example.com/security.rss"}
```

To find a winget ID, browse [winget-pkgs/manifests](https://github.com/microsoft/winget-pkgs/tree/master/manifests):
`manifests/n/Notepad++/Notepad++` is `Notepad++.Notepad++`.

## Features

<table>
<tr><td width="50%">

**🧩 One entry per CVE**
When KEV, NVD, the vendor and the news all report the same CVE, you see one entry that links to all of
them. The vendor's own bulletin supplies the title, and the highest score wins.

**⬆️ Escalation tracking**
CISA often adds a CVE to KEV a week or two after it's published. When an entry moves up a tier, it's marked
**escalated**, shows the tier it came from, and goes back to the top of the overview.

**🎯 Ranked, with the reason**
Every entry says why it's CRITICAL, HIGH or INFO: "in CISA KEV (due 2026-12-30)", "EPSS 0.73 with CVSS 8.1",
"vendor priority Critical". You can see exactly why it was ranked the way it was.

**🔕 No day-one flood**
Whatever's already out there on the first run is saved as baseline. It's still searchable in History, but
it stays out of "new".

</td><td width="50%">

**📜 A year of history**
Search titles, CVEs, products and summaries. Filter by tier, product, date, or new only. Click an entry to
see the summary, why it was ranked, when it was first seen and every source that reported it.

**🩺 Source health at a glance**
Each source has its own schedule and its own row: last good run, items found, and the error if it's
failing. One broken feed never stops the others.

**🔌 JSON API**
`/api/status` and `/api/alerts` (with the same filters as History) feed your own scripts, a status
board or a monitoring tool.

**🪶 Small and self-contained**
One container, one SQLite file, three Python dependencies. No external fonts or scripts, so it works
offline on a LAN. Times show in your browser's time zone.

</td></tr>
</table>

<div align="center">
<img src="docs/images/history.png" alt="History: every advisory kept, filtered to one product" width="900">
</div>

## Settings

Everything is set with environment variables in `.env`. All of them are optional.

| Setting | Default | What it does |
|---|---|---|
| `DASHBOARD_USER`, `DASHBOARD_PASSWORD` | – | Ask for a password (HTTP basic auth) on every page and the API. Set both, or neither. |
| `NVD_API_KEY` | – | A free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key). NVD allows 5 requests in 30 seconds without one and 50 with one. |
| `GITHUB_TOKEN` | – | A [fine-grained token](https://github.com/settings/personal-access-tokens) with **no permissions**, for the winget check. It raises GitHub's limit from 60 to 5,000 requests an hour. |
| `EPSS_PROMOTE` | `0.5` | A HIGH entry whose EPSS reaches this becomes CRITICAL (0–1). |
| `BACKFILL_DAYS` | `7` | On the first run, KEV entries added in the last N days count as new. |
| `KEEP_DAYS` | `365` | How long entries are kept after they last changed. |
| `CHECK_EVERY` | `60` | Seconds between collector ticks. Each source keeps its own schedule (above). |
| `DASHBOARD_TITLE` | `Advisory Watch` | The name in the header and the browser tab. |
| `COLLECTOR` | `on` | `off` serves the dashboard without checking anything, for example a second read-only copy on the same volume. |

## Commands

Run these inside the container, for example `docker compose exec advisory-watch python -m advisories collect --dry-run`:

| Command | What it does |
|---|---|
| `collect --dry-run` | Run one check on a throwaway copy of the data and print what's new or escalated. Changes nothing |
| `collect --dry-run --all-items --all-new` | The same, but list everything found and how each item was ranked |
| `collect --dry-run --only kev` | Just one source: `kev`, `nvd`, `teamviewer`, `winget` or `news:<feed name>` |
| `collect` | Run a real check now, instead of waiting for the collector |
| `watchlist` | Check your watchlist file and list what it watches |

## Safe by design

- **Read-only.** The dashboard has no forms that change anything and no write routes. It never posts or
  sends anything.
- **Secrets stay in the environment.** The password and API keys are read from `.env` only. They are never
  written to disk, shown on a page or returned by the API.
- **Locked-down pages:**
  - a strict Content-Security-Policy, with no inline scripts and nothing loaded from other sites;
  - pages can't be framed;
  - no referrer is sent;
  - every title and summary from the sources is escaped.
- **Runs as non-root** (uid 1000) in its own container, and listens on `127.0.0.1` unless you change it.
- **Outside calls, and nothing else:**
  - `www.cisa.gov` (KEV)
  - `services.nvd.nist.gov` (NVD)
  - `api.first.org` (EPSS)
  - `www.teamviewer.com` (bulletins)
  - `api.github.com` (winget)
  - the feeds on your watchlist

  Requests identify themselves as `advisory-watch/1.0`. No telemetry.

## Where things live

- **`/data`** (the `advisory-data` volume): `advisories.db`, one SQLite file. It holds every entry, the
  KEV catalogue, cached EPSS scores, the last version seen per winget ID, and each source's health.
- **`config/watchlist.yaml`**: your watchlist, mounted read-only at `/config`. Optional.
- **`.env`**: optional settings and secrets.

## Build from source and run the tests

The image is self-contained: `docker build -t advisory-watch .`. The tests mock every outside call. They
need Linux or macOS (the collector uses `fcntl`), so on Windows run them in a container:

```sh
docker run --rm -v "$PWD:/src:ro" python:3.12.15-slim-trixie sh -c \
  'cp -r /src /w && cd /w && pip install -q -r requirements.txt -r requirements-dev.txt && python -m pytest -q tests'
```

They cover:
- the ranking rules;
- every source parser;
- grouping by CVE, baseline and escalation;
- the store's search;
- the settings;
- the command line;
- the dashboard: pages, API, password and security headers.

CI runs them on every push, then builds the image and checks that it comes up healthy and serves the
dashboard.

| Path | What it is |
|---|---|
| `advisories/sources/` | One module per source. Each has `fetch(ctx) -> list[Item]` and raises `FetchError` when it fails |
| `advisories/engine.py` | One check: run the due sources, group by CVE, add EPSS and KEV, rank, save |
| `advisories/tiering.py` | The ranking rules, as pure functions |
| `advisories/store.py` | SQLite storage and the History search |
| `advisories/collector.py` | The background loop, kept to one at a time by a file lock |
| `advisories/web.py`, `templates/`, `static/` | The dashboard and the JSON API (Flask) |
| `advisories/watchlist.yaml` | The built-in watchlist |
| `tests/` | The tests |

To add a source:
1. Add a module to `advisories/sources/`.
2. Register it in `sources.build()`.
3. Give its `kind` a rank in `model.SOURCE_RANK`.

Advisory Watch started as the Advisories module of [Compass](https://github.com/bothamad/compass-dashboard).
This is the same engine on its own, as a dashboard.

## License

[MIT](LICENSE)
