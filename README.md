# Advisory Watch

A self-hosted dashboard for the security advisories that matter to you. It watches a list of products
(remote-access tools, firewalls, archivers, anything you add) and gathers four kinds of information about
them into one ranked view:
- vendor advisories
- new CVEs
- exploitation news
- new versions

Every CVE gets an EPSS score and a CISA KEV check. Then it is ranked CRITICAL, HIGH or INFO, with the reason
shown.

It runs as one small Docker container: no database server, no outside services you sign up for, no
telemetry. It's read-only: it never posts or sends anything anywhere.

## What it does

- **Collects** from five kinds of source, each on its own schedule:

  | Source | What | How often |
  |---|---|---|
  | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | known exploited vulnerabilities for watched products | 30 min |
  | [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | CVEs changed since the last run, by keyword | 2 h |
  | [TeamViewer security bulletins](https://www.teamviewer.com/en/resources/trust-center/security-bulletins/) | the vendor's own bulletins, with its priority rating | 2 h |
  | News and researcher feeds (RSS/Atom) | BleepingComputer, The Hacker News, Huntress, watchTowr Labs (add your own) | 30 min |
  | [winget-pkgs](https://github.com/microsoft/winget-pkgs) | new versions of the products you install | 6 h |

- **Groups by CVE.** The same CVE reported by KEV, NVD, a vendor and the news becomes one entry that lists
  every source. The most authoritative source supplies the title and link, and the highest score wins.
- **Enriches** every CVE with its [EPSS](https://www.first.org/epss/) score (the probability it will be
  exploited in the next 30 days) and with CISA KEV, including KEV's "known ransomware use" flag.
- **Ranks** each entry:

  | Tier | When |
  |---|---|
  | **CRITICAL** | the CVE is in CISA KEV; or news says it's exploited in the wild, a zero-day, or has a public exploit; or it would be HIGH and its EPSS is ≥ 0.5 |
  | **HIGH** | CVSS ≥ 7.0; or the vendor rates it Critical, High or Important; or a new version of a product flagged `high_risk` |
  | **INFO** | anything else that matches the watchlist |

- **Tracks escalation.** When an entry later qualifies for a higher tier (say CISA adds it to KEV a week
  after you first saw it), it's marked **escalated**, with the tier it came from, and goes back to the top
  of the overview.
- **Avoids a day-one flood.** The first run of each source records what's already out there as
  *baseline*. Everything after that is *new*. The exception is KEV entries for your products added in the
  last 7 days, which count as new from the start.
- **Keeps a year of history,** with search (title, CVE, product, summary) and filters (tier, product, date,
  new only).

### The dashboard

- **Overview** shows:
  - how many critical, high and info items are new or escalated this week;
  - anything that needs attention (a failing source, a broken watchlist);
  - the latest new and escalated items;
  - each source's health and last good run;
  - the watchlist, with the last version seen in winget.

  The page refreshes itself every 5 minutes.
- **History** shows everything kept, 50 per page, with search and filters. Click an entry to see:
  - the summary;
  - why it got its tier;
  - when it was first seen and when it escalated;
  - a link to every source that reported it.
- **JSON API:** `GET /api/status` and `GET /api/alerts` (same filters as History), for your own scripts or
  a monitoring tool. `GET /healthz` is for Docker's health check.

Times are shown in your browser's time zone.

## Quick start

You need Docker with the Compose plugin.

```sh
git clone https://github.com/bothamad/advisory-watch.git
cd advisory-watch
cp .env.example .env          # optional: set a password, API keys
docker compose up -d --build
```

Open **http://localhost:8080**. The first collection starts within a minute and takes a few minutes: NVD is
rate-limited and every CVE gets an EPSS lookup. Sources appear on the overview as they finish, and the
History page fills up once the first cycle ends.

`compose.yml` publishes the port on `127.0.0.1` only. To reach it from other machines, do one of these:
- Put it behind your reverse proxy (Traefik, Caddy, nginx) and let the proxy handle TLS and sign-in.
- Set `DASHBOARD_USER` and `DASHBOARD_PASSWORD` and change the port to `"8080:8080"`.

To update:

```sh
git pull && docker compose up -d --build
```

Your data is in the `advisory-data` volume and survives rebuilds.

## Configuration

Everything is set with environment variables, in `.env` next to `compose.yml`. All of them are optional.

| Variable | Default | What it does |
|---|---|---|
| `DASHBOARD_USER`, `DASHBOARD_PASSWORD` | — | Require HTTP basic auth on every page and the API (not `/healthz`). Set both, or neither. |
| `NVD_API_KEY` | — | A free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key). NVD allows 5 requests in 30 s without one and 50 with one, so NVD runs finish much sooner. |
| `GITHUB_TOKEN` | — | For the winget version watch. A [fine-grained token](https://github.com/settings/personal-access-tokens) with **no permissions** raises GitHub's limit from 60 to 5,000 requests an hour. |
| `EPSS_PROMOTE` | `0.5` | A HIGH entry whose EPSS reaches this becomes CRITICAL (0–1). |
| `BACKFILL_DAYS` | `7` | On the first run, KEV entries added in the last N days count as new rather than baseline. |
| `KEEP_DAYS` | `365` | How long entries are kept after they last changed. |
| `CHECK_EVERY` | `60` | Seconds between collector ticks. Each source still keeps its own interval (above). |
| `DASHBOARD_TITLE` | `Advisory Watch` | Shown in the header and the browser tab. |
| `COLLECTOR` | `on` | `off` runs the dashboard without collecting, for example a second read-only instance on the same volume. |
| `DATA_DIR` | `/data` | Where the SQLite database lives. |
| `WATCHLIST_FILE` | `/config/watchlist.yaml` | Your watchlist. If the file doesn't exist, the built-in one is used. |

Secrets (`DASHBOARD_PASSWORD`, `NVD_API_KEY`, `GITHUB_TOKEN`) are only ever read from the environment. They
are never written to disk, shown on a page or returned by the API.

## The watchlist

The built-in watchlist ([`advisories/watchlist.yaml`](advisories/watchlist.yaml)) covers:
- remote access: TeamViewer, AnyDesk, ScreenConnect, Splashtop, N-able;
- network gear: MikroTik RouterOS, Ubiquiti UniFi, Fortinet;
- Microsoft Windows (KEV only, or it would drown everything else);
- common tools: 7-Zip, WinRAR and Notepad++.

To change it, copy it to `config/watchlist.yaml` and edit it there:

```sh
cp advisories/watchlist.yaml config/watchlist.yaml
```

The `config/` folder is mounted read-only at `/config`. Your file replaces the built-in one completely. It's
re-read every cycle, so you don't need to restart. If it has a mistake, the overview says so and nothing is
checked until it's fixed. Use `docker compose exec advisory-watch python -m advisories watchlist` to check a
file and list what it watches.

```yaml
products:
  - name: TeamViewer               # shown on the dashboard
    aliases: [teamviewer]          # words that mean this product in KEV entries and news (whole words, any case)
    nvd_keywords: [teamviewer]     # NVD keyword searches (one request each per NVD run)
    winget_id: TeamViewer.TeamViewer   # one or more winget package IDs to watch for new versions
    high_risk: true                # a new version counts as HIGH, not INFO
  - name: Microsoft Windows
    aliases: [microsoft windows, windows server]
    sources: [kev]                 # only these sources may match it: kev, nvd, vendor, news, winget

# Words in a news item that make it CRITICAL (it must also mention a watched product)
exploit_keywords: ["exploited in the wild", "actively exploited", "zero-day", "0-day", "public exploit",
                   "proof-of-concept", "poc released", "under attack"]

# News and researcher feeds (RSS or Atom). Only items that mention a watched product are kept.
feeds:
  - {name: BleepingComputer, url: "https://www.bleepingcomputer.com/feed/"}
  - {name: My vendor's blog, url: "https://example.com/security.rss"}
  - {name: Some feed, url: "https://example.org/feed", enabled: false}
```

To check a winget ID, look for the folder under `manifests/<first letter>/` in
[microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs/tree/master/manifests). The ID is the
publisher and package folder names joined by a dot (for example `manifests/n/Notepad++/Notepad++` is
`Notepad++.Notepad++`).

## Command line

Run these inside the container:

```sh
# one cycle on a throwaway copy of the database: print what's new or escalated, change nothing
docker compose exec advisory-watch python -m advisories collect --dry-run

# the same, listing everything the sources returned and how each was ranked
docker compose exec advisory-watch python -m advisories collect --dry-run --all-items --all-new

# just one source (kev, nvd, teamviewer, winget, news:<feed name>)
docker compose exec advisory-watch python -m advisories collect --dry-run --only kev --all-new

# run a real cycle now, rather than waiting for the collector
docker compose exec advisory-watch python -m advisories collect

# check the watchlist
docker compose exec advisory-watch python -m advisories watchlist
```

## How it works

```
 sources ─┬─ CISA KEV ──────┐
          ├─ NVD ───────────┤                ┌─ EPSS (api.first.org, cached a day)
          ├─ vendor ────────┼─▶ group by CVE ─┼─ CISA KEV table          ─▶ tier ─▶ SQLite ─▶ dashboard / API
          ├─ news feeds ────┤                └─ (escalate if it moved up)
          └─ winget ────────┘
```

- **Collector:**
  - A background thread in the web process wakes every `CHECK_EVERY` seconds and runs whichever sources are
    due.
  - A file lock in the data folder keeps it to one collector, even with several workers or containers on
    one volume.
  - One failing source doesn't stop the others. Its failures are counted and shown on the overview.
  - NVD gets one retry on a timeout or 5xx.
- **Storage:** one SQLite file (`/data/advisories.db`, WAL mode). It holds:
  - the entries;
  - a CVE → entry map;
  - the KEV catalogue;
  - cached EPSS scores;
  - the last version seen per winget ID;
  - each source's health and cursor.
- **Web:** Flask behind gunicorn, server-rendered, with no outside fonts, scripts or images. It sends a
  strict Content-Security-Policy and has no write routes at all.
- **Container:** `python:3.12-slim`, running as uid 1000. Three dependencies (Flask, gunicorn, PyYAML),
  pinned in `requirements.txt`.

### Outside calls

These are the only hosts it contacts:

| Host | Why |
|---|---|
| `www.cisa.gov` | the KEV catalogue (JSON) |
| `services.nvd.nist.gov` | NVD CVE API 2.0 |
| `api.first.org` | EPSS scores |
| `www.teamviewer.com` | TeamViewer's security bulletins page |
| `api.github.com` | winget-pkgs versions |
| the feeds in your watchlist | news and researcher RSS/Atom |

Requests identify themselves as `advisory-watch/1.0`.

## Development

```sh
python3.12 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q tests
```

The collector uses `fcntl`, so run it on Linux or macOS, or in Docker. The tests mock every HTTP call and
need no network access. CI (`.github/workflows/ci.yml`) runs the tests, builds the image, and checks that
it gets healthy and serves the dashboard.

To add a source, add a module in `advisories/sources/`. It needs a `Source` subclass with `name`, `label`,
`kind`, `interval` and `fetch(ctx) -> list[Item]`. Register it in `sources.build()` and give its `kind` a
rank in `model.SOURCE_RANK`. `fetch` raises `FetchError` on failure, and the collector records it.

## Origin

Advisory Watch started as the Advisories module of [Compass](https://github.com/bothamad/compass-dashboard),
a dashboard for self-hosted networks. This is the same engine on its own, without Compass and without the
Discord alerting.

## License

MIT. See [LICENSE](LICENSE).
