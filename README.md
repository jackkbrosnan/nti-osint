# NTI OSINT Threat Intelligence Pipeline

A daily threat intelligence pipeline for nuclear security monitoring. Ingests from nine open-source feeds, geofences events against 195 nuclear and radiological sites worldwide, scores by relevance, and delivers a digest to a Microsoft Teams channel via webhook.

Built as a proof-of-concept at the Nuclear Threat Initiative (NTI).

---

## How It Works

```
Feeds (9)
  ├── USGS Earthquakes
  ├── NOAA/NWS Active Alerts
  ├── ACLED Conflict Events  ──┐
  ├── GDELT Events 2.0      ──┤─── Geofence (200km radius) ──► Alerts table
  │                            │
  ├── GDELT DOC News        ──┐│
  ├── NewsAPI               ──┤┘
  ├── NIST NVD (ICS CVEs)   ──┤─── Relevance scoring ──► Digest (skip geofence)
  ├── DHS NTAS Advisories   ──┤
  └── CISA KEV              ──┘

Digest ──► Microsoft Teams Adaptive Card
```

**Geospatial feeds** (USGS, NOAA, ACLED, GDELT Events) are checked against every monitored site using a haversine radius filter. Events that clear the distance and minimum severity thresholds are written to the `alerts` table.

**Non-geospatial feeds** (GDELT DOC, NewsAPI, NVD, NTAS, CISA KEV) skip the geofence and surface directly in named digest sections.

All events are scored 0.0–1.0 against a 34-term keyword list. Events below `MIN_RELEVANCE_SCORE` are stored but suppressed from the digest. This is the primary noise-reduction lever.

---

## Feeds

| Feed | Type | Auth | Status |
|------|------|------|--------|
| USGS Earthquakes | Geospatial | None | Active |
| NOAA/NWS Alerts | Geospatial | None | Active |
| GDELT Events 2.0 | Geospatial (conflict) | None | Active — disable when ACLED Research tier is active |
| ACLED Conflict | Geospatial | OAuth2 Bearer | Blocked — needs Research tier access |
| GDELT DOC News | Non-geospatial | None | Active |
| NewsAPI | Non-geospatial | API key | Active |
| NIST NVD | Non-geospatial (ICS CVEs) | Optional API key | Active |
| DHS NTAS | Non-geospatial | None | Active — feed is currently empty |
| CISA KEV | Non-geospatial | None | Active |

---

## Prerequisites

- Docker Desktop (recommended deployment)
- **or** Python 3.11+ with pyenv for local development

API credentials required:
- `NEWSAPI_KEY` — free tier at [newsapi.org](https://newsapi.org)
- `TEAMS_WEBHOOK_URL` — Teams channel → **...** → Workflows → "Post to a channel when a webhook request is received"
- `ACLED_USERNAME` / `ACLED_PASSWORD` — [acleddata.com](https://acleddata.com) (Research tier required)
- `NVD_API_KEY` — optional; raises rate limit. Register at [nvd.nist.gov/developers](https://nvd.nist.gov/developers)

---

## Deployment (Docker)

This is the recommended path for persistent, handoff-friendly deployment.

**1. Clone and configure**

```sh
git clone <repo-url>
cd nti-osint
cp .env.example .env   # then fill in credentials
```

`.env` file format:

```
TEAMS_WEBHOOK_URL=https://prod-xx.westus.logic.azure.com/...
NEWSAPI_KEY=your_key_here
ACLED_USERNAME=you@example.com
ACLED_PASSWORD=your_password_here
NVD_API_KEY=your_key_here   # optional
```

**2. Build and start**

```sh
docker compose up -d
```

The container will:
1. Initialize the SQLite database and load the 195-site nuclear sites reference data
2. Start the scheduler — pipeline runs daily at 07:00 UTC by default

The database is persisted in a named Docker volume (`nti-osint_nti-osint-data`) and survives container restarts and image rebuilds.

**3. Useful commands**

```sh
# Watch live logs
docker compose logs -f nti-osint

# Run the pipeline immediately (e.g., to test after deploy)
docker compose run --rm -e RUN_ON_START=true nti-osint

# Run manually inside the running container
docker exec -it <container_id> python /app/run.py

# Dry run (prints digest to stdout without sending to Teams)
docker exec -it <container_id> python /app/run.py --dry-run

# Rebuild after code changes
docker compose up -d --build
```

**Changing the run time**

Edit `docker-compose.yml` and set `RUN_HOUR` to the desired UTC hour (0–23), then `docker compose up -d`.

---

## Local Development

```sh
# Requires Python 3.11 (managed via pyenv)
pyenv install 3.11.9
pyenv local 3.11.9

pip install haversine requests

# Initialize database, load sites, seed keywords
python db/init_db.py

# Full pipeline run
python run.py

# Ingest only, no digest delivery
python run.py --no-digest

# Print digest to stdout without sending
python run.py --dry-run
```

---

## Configuration

All tuning parameters are in [config.py](config.py). No other files need to be edited for threshold adjustments.

### Noise reduction

| Parameter | Default | Effect |
|-----------|---------|--------|
| `MIN_RELEVANCE_SCORE` | `0.2` | Minimum keyword score (0–1) to appear in digest. Raise to reduce noise. |
| `MIN_SEVERITY[event_type]` | varies | Minimum normalized severity (0–10) to write to alerts table. |
| `GDELT_EVENTS_MIN_GOLDSTEIN` | `-3.0` | GoldsteinScale floor. `-3` = meaningful conflict. Raise toward `0` to reduce volume. |
| `GDELT_EVENTS_MIN_MENTIONS` | `2` | Min cross-source mentions. Filters single-article GDELT noise. |

### Lookback windows

| Parameter | Default | Notes |
|-----------|---------|-------|
| `DIGEST_LOOKBACK_HOURS` | `24` | How far back the digest looks for unsent alerts. |
| `NEWSAPI_LOOKBACK_HOURS` | `48` | Extended to 48h to account for free-tier indexing delay. |
| `NVD_LOOKBACK_HOURS` | `48` | NVD has ~24h processing delay; 48h window catches recent CVEs. |
| `GDELT_EVENTS_LOOKBACK_HOURS` | `24` | 24h = 96 files (~5.5MB downloaded per run). |

### Geofence radii

Default is 200km. Per site-type overrides in `SITE_TYPE_RADIUS`:

```python
"reactor":           200 km
"research_reactor":  100 km
"enrichment":        300 km
"storage":           150 km
```

---

## Project Structure

```
nti-osint/
├── config.py               # All tunable parameters and credentials
├── run.py                  # Pipeline orchestrator
├── db/
│   ├── schema.sql          # SQLite schema
│   └── init_db.py          # DB init, site load, keyword seed (idempotent)
├── ingest/                 # One module per feed; each returns raw dicts
│   ├── usgs.py
│   ├── noaa.py
│   ├── acled.py
│   ├── gdelt_events.py
│   ├── gdelt.py
│   ├── newsapi.py
│   ├── nvd.py
│   ├── ntas.py
│   └── cisa_kev.py
├── normalize/
│   └── normalizer.py       # Feed-specific normalizers → common event schema
├── alerts/
│   └── geofence.py         # Haversine geofence; writes to alerts table
├── digest/
│   └── digest.py           # Fetch, score, format, deliver
├── data/
│   └── sites/
│       └── nuclear_sites.csv   # 195 nuclear/radiological sites (gitignored)
├── Dockerfile
├── docker-compose.yml
└── docker-entrypoint.sh
```

---

## Database

SQLite with WAL mode. Initialized by `db/init_db.py` (safe to re-run).

Key tables:
- **`sites`** — 195 monitored nuclear and radiological sites with lat/lon and site type
- **`events`** — normalized ingest from all feeds; `source_id` + `source` is the dedup key
- **`alerts`** — events that passed geofence and severity thresholds; `digest_sent` tracks delivery
- **`keywords`** — 34-term weighted keyword list used for relevance scoring
- **`feed_runs`** — per-feed run log with status and event count

The `geofenced_at` column on `events` is the idempotency marker for the geofence step. Events with `geofenced_at IS NULL` are processed on the next run, so a pipeline crash mid-run does not lose events.

---

## Handoff Notes

The pipeline has no external state dependencies beyond the Docker volume and the `.env` file. To move it to a new host:

```sh
# On new host
git clone <repo-url>
cd nti-osint
# Restore .env with credentials
docker compose up -d --build
```

The database will be empty on first run and backfill from feed lookback windows (24–48h depending on the feed). GDELT Events will take the longest on first run (~96 files, ~30s).

If migrating an existing database, copy the Docker volume data:
```sh
# On old host
docker run --rm -v nti-osint_nti-osint-data:/data -v $(pwd):/backup alpine \
  tar czf /backup/nti-osint-data.tar.gz -C /data .

# On new host (after docker compose up -d)
docker run --rm -v nti-osint_nti-osint-data:/data -v $(pwd):/backup alpine \
  tar xzf /backup/nti-osint-data.tar.gz -C /data
```

---

## Known Limitations

- **ACLED** requires Research tier access. GDELT Events 2.0 serves as a geospatial conflict bridge in the interim, but GDELT's NLP misclassifies some corporate/legal events as conflict. Tune `GDELT_EVENTS_MIN_GOLDSTEIN` and `GDELT_EVENTS_MIN_MENTIONS` to reduce noise.
- **DHS NTAS** feed schema is undocumented. The parser handles known field-name variants but may need adjustment when a real advisory is issued.
- **GDELT DOC** rate-limits aggressively. Timeouts are caught and skipped; the next daily run will pick up missed articles via the lookback window.
- **NewsAPI** free tier has a ~24h indexing delay and returns duplicate coverage of major stories. The 48h lookback window compensates for the delay; duplicate coverage is a Phase B LLM summarization problem.
