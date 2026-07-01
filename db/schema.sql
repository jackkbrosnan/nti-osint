-- NTI OSINT Threat Intelligence Pipeline
-- SQLite schema -- portable to PostgreSQL+PostGIS for Phase B
-- All table definitions live here; init_db.py executes this file at setup


-- ---------------------------------------------------------------------------
-- sites: nuclear facility reference -- the anchor for all geofence logic
-- Seeded from IAEA PRIS; extend by inserting rows, no code changes needed
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sites (
    site_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    site_name        TEXT    NOT NULL,
    country          TEXT    NOT NULL,
    lat              REAL    NOT NULL,
    lon              REAL    NOT NULL,
    site_type        TEXT    NOT NULL,  -- 'reactor', 'research_reactor',
                                        -- 'enrichment', 'storage', 'other'
    operational      INTEGER DEFAULT 1, -- 1=active, 0=decommissioned
    alert_sensitivity TEXT   DEFAULT 'standard', -- 'high', 'standard', 'low'
    source           TEXT,              -- e.g. 'IAEA_PRIS', 'manual'
    notes            TEXT,
    created_at       TEXT    DEFAULT (datetime('now'))
);


-- ---------------------------------------------------------------------------
-- events: unified inbox for all five feeds
-- Fields that don't apply to a given feed are stored as NULL
-- geofenced_at is NULL until the geofence step processes the row -- this is
-- what makes pipeline runs idempotent (only process unprocessed events)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS events (
    event_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    source           TEXT    NOT NULL,  -- 'usgs', 'gdelt', 'acled',
                                        -- 'cisa_kev', 'iaea_pris'
    source_id        TEXT,              -- original ID from upstream feed
    event_type       TEXT    NOT NULL,  -- controlled vocab (see docs):
                                        -- earthquake, natural_hazard,
                                        -- conflict_battle, conflict_explosion,
                                        -- conflict_other, news_nuclear,
                                        -- news_political, cyber_ics,
                                        -- cyber_general
    title            TEXT,
    description      TEXT,
    severity         REAL,              -- normalized 0.0-10.0
    severity_raw     TEXT,              -- original value from feed
    lat              REAL,              -- NULL for non-geospatial (CISA KEV)
    lon              REAL,
    country          TEXT,
    location_name    TEXT,
    event_time       TEXT    NOT NULL,  -- ISO 8601 UTC
    ingested_at      TEXT    DEFAULT (datetime('now')),
    geofenced_at     TEXT,              -- NULL = not yet processed by geofence
    tags             TEXT,              -- pipe-delimited upstream signal:
                                        -- GDELT themes, ACLED sub_event_type,
                                        -- CISA product/vendor
    relevance_score  REAL,              -- 0.0-1.0, computed from keywords table
    url              TEXT,
    raw_json         TEXT               -- original payload for debugging
);

CREATE INDEX IF NOT EXISTS idx_events_source
    ON events(source);

CREATE INDEX IF NOT EXISTS idx_events_event_time
    ON events(event_time);

CREATE INDEX IF NOT EXISTS idx_events_geofenced_at
    ON events(geofenced_at)
    WHERE geofenced_at IS NULL;        -- partial index: fast lookup of unprocessed rows

CREATE UNIQUE INDEX IF NOT EXISTS idx_events_dedup
    ON events(source, source_id);


-- ---------------------------------------------------------------------------
-- alerts: output of geofence logic
-- Written when an event falls within threshold distance of a site
-- Drives the digest and will drive Phase B dashboard notifications
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS alerts (
    alert_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id         INTEGER NOT NULL REFERENCES events(event_id),
    site_id          INTEGER NOT NULL REFERENCES sites(site_id),
    distance_km      REAL    NOT NULL,
    threshold_km     REAL    NOT NULL,
    alerted_at       TEXT    DEFAULT (datetime('now')),
    digest_sent      INTEGER DEFAULT 0, -- 0=pending, 1=included in digest
    suppressed       INTEGER DEFAULT 0  -- 1=manually suppressed, skip digest
);

CREATE INDEX IF NOT EXISTS idx_alerts_digest
    ON alerts(digest_sent, suppressed)
    WHERE digest_sent = 0 AND suppressed = 0; -- fast digest queue lookup


-- ---------------------------------------------------------------------------
-- feed_runs: operational log for each pipeline run per source
-- Use this to detect silent feed failures and track ingest volume over time
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS feed_runs (
    run_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    source           TEXT    NOT NULL,  -- matches events.source vocab
    run_at           TEXT    DEFAULT (datetime('now')),
    status           TEXT    NOT NULL,  -- 'success', 'error', 'empty'
    events_ingested  INTEGER DEFAULT 0,
    error_message    TEXT               -- NULL on success
);

CREATE INDEX IF NOT EXISTS idx_feed_runs_source
    ON feed_runs(source, run_at);


-- ---------------------------------------------------------------------------
-- cast_forecasts: ACLED CAST monthly conflict risk forecasts
-- Subnational (admin1) predicted event counts per country per month.
-- Bypasses the events/alerts flow -- used directly by the digest as a
-- conflict risk context layer. Stored with year+month_num for sortability
-- since ACLED returns month names ("January"), not integers.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cast_forecasts (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    country          TEXT    NOT NULL,
    admin1           TEXT    NOT NULL,
    year             INTEGER NOT NULL,
    month_num        INTEGER NOT NULL,  -- 1-12
    month_name       TEXT    NOT NULL,  -- "January" etc., as returned by ACLED
    total_forecast   INTEGER DEFAULT 0,
    battles_forecast INTEGER DEFAULT 0,
    erv_forecast     INTEGER DEFAULT 0,  -- Explosions/Remote Violence
    vac_forecast     INTEGER DEFAULT 0,  -- Violence Against Civilians
    total_observed   INTEGER,            -- NULL = not yet observed (true forecast)
    fetched_at       TEXT    DEFAULT (datetime('now')),
    UNIQUE(country, admin1, year, month_num)
);

CREATE INDEX IF NOT EXISTS idx_cast_country_period
    ON cast_forecasts(country, year, month_num);


-- ---------------------------------------------------------------------------
-- keywords: dynamic relevance tuning surface
-- Normalizer scores events against this table to compute relevance_score
-- Phase B UI will expose this as a simple add/toggle/weight interface
-- Seed with nuclear-domain terms at init time (see init_db.py)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS keywords (
    keyword_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    term             TEXT    NOT NULL UNIQUE,
    weight           REAL    DEFAULT 1.0,  -- higher = more relevant
    source           TEXT,                 -- NULL = apply to all feeds
    active           INTEGER DEFAULT 1,    -- 0 = disabled without deleting
    notes            TEXT,
    created_at       TEXT    DEFAULT (datetime('now'))
);
