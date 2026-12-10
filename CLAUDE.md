# Advisory Watch

Advisory Watch is a self-hosted, read-only dashboard for security advisories about a watchlist of products.
- It collects from CISA KEV, NVD, vendor bulletins (TeamViewer), RSS/Atom news feeds and winget versions.
- It groups reports by CVE, adds EPSS scores and KEV status, and ranks each entry CRITICAL / HIGH / INFO with the reason.
- It tracks escalations, and marks what a source finds on its first run as "baseline".
- It never posts or sends anything anywhere.

- Repo: public (MIT) at github.com/bothamad/advisory-watch.
- It started as the Advisories module of [Compass](https://github.com/bothamad/compass-dashboard) (`products/advisories.py` + `advisories/`). The two engines are now separate copies. A fix to a source parser or the ranking rules usually belongs in both: say so when it applies.
- The repo is public and must stay generic. No homelab values: no real hostnames, LAN IPs, home paths or personal time zone. Commits use the GitHub no-reply address.
- Machine-specific notes (local paths, the demo server, deploy steps) live in `CLAUDE.local.md`, which git ignores. Never copy them into a tracked file.

## Layout
| Path | What it is |
|---|---|
| `advisories/sources/` | One module per source. Each has `fetch(ctx) -> list[Item]` and raises `FetchError` when it fails |
| `advisories/engine.py` | One cycle: run due sources, group by CVE, enrich (EPSS, KEV), rank, save. Events: new / escalated / baseline / seen |
| `advisories/tiering.py` | The ranking rules, as pure functions |
| `advisories/store.py` | SQLite (WAL) storage, `history()` search, counts, pruning |
| `advisories/collector.py` | The background thread in the web process, kept to one at a time by an fcntl lock on DATA_DIR |
| `advisories/web.py`, `templates/`, `static/` | Flask dashboard (Overview, History), `/api/status`, `/api/alerts`, `/healthz` |
| `advisories/config.py` | All settings come from env vars only |
| `advisories/watchlist.yaml` | The built-in watchlist. A user's file at /config/watchlist.yaml replaces it |
| `tests/` | pytest with every HTTP call mocked |

## Rules
1. **Read-only.** No write routes and no forms that change state. The only action is a GET with filters.
2. **Secrets come from env only** (DASHBOARD_PASSWORD, NVD_API_KEY, GITHUB_TOKEN). They are never written to disk, shown on a page or returned by the API.
3. **Keep the strict CSP:**
   - no inline scripts or styles;
   - nothing loaded from other sites (no CDNs, fonts or images);
   - every value from a source is escaped.
4. **Outside calls:** only cisa.gov, services.nvd.nist.gov, api.first.org, teamviewer.com, api.github.com and the watchlist's feeds. A new outside host goes in the README's "Safe by design" list.
5. **Dependencies:** only Flask, gunicorn and PyYAML, pinned. Ask before adding one. Images are pinned too (python:3.12.15-slim-trixie).
6. **One broken source must never stop the others.** Record its failure on the source's health row.
7. **Schema:** a schema change in store.py must keep existing /data/advisories.db files working. Add the column with ALTER TABLE if it's missing; never require a wipe.
8. **The container** runs as uid 1000 and listens on 127.0.0.1 in compose.yml.

## Develop and test
Tests need Linux (fcntl). Run them in a throwaway container:

    docker run --rm -v "$PWD:/src:ro" python:3.12.15-slim-trixie sh -c 'cp -r /src /w && cd /w && pip install -q -r requirements.txt -r requirements-dev.txt && python -m pytest -q tests'

- Every new page, route or API field gets a test.
- CI (.github/workflows/ci.yml) runs the tests, then builds the image and checks that it gets healthy and serves `/`.
- Branch from main, one feature per PR. Update the README's tables when a setting, source or outside call changes. Don't commit .env, databases or anything from a real install.
- The README follows the same layout as the user's other public repos:
  - centered icon, tagline, badges and a screenshot;
  - Why this exists, What it checks, Quick start, Features grid, Settings, Commands;
  - Safe by design, Where things live, Build from source, License.

  Retake the screenshots (docs/images/) with headless Chrome against real data when the UI changes.

## Live demo
https://demoadvisory.penguhosting.co.za is public, with no password, on purpose. How it is hosted and deployed is in `CLAUDE.local.md`. Don't touch the live server unless asked.

## Ideas not done yet
- Prebuilt images on ghcr.io (amd64 + arm64) on a version tag, like Compass's release.yml.
- More vendor-bulletin sources (AnyDesk, Fortinet PSIRT, MikroTik).
- Optional outgoing notifications as a separate, off-by-default module. Only if asked: the product is read-only by design.
