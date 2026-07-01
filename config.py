"""
NTI OSINT Pipeline -- central configuration.

All tunable parameters live here. No logic files need to be edited to adjust
thresholds, credentials, or feed filters.

API keys and webhook URLs can alternatively be set as environment variables
(the os.environ.get calls below will prefer the environment over the defaults).
A .env file is not loaded automatically -- export vars in your shell or set
them directly in this file for local development.
"""
import os
import pathlib

# Load .env if present (simple key=value, no dependency required)
_env_file = pathlib.Path(__file__).parent / ".env"
if _env_file.exists():
    for _line in _env_file.read_text().splitlines():
        _line = _line.strip()
        if _line and not _line.startswith("#") and "=" in _line:
            _k, _v = _line.split("=", 1)
            os.environ.setdefault(_k.strip(), _v.strip())

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

ROOT    = pathlib.Path(__file__).parent
_db_env = os.environ.get("DB_PATH")
DB_PATH = pathlib.Path(_db_env) if _db_env else ROOT / "nti_osint.db"

# ---------------------------------------------------------------------------
# Geofence settings
# ---------------------------------------------------------------------------

DEFAULT_RADIUS_KM = 5

# Per site_type overrides -- takes precedence over DEFAULT_RADIUS_KM
SITE_TYPE_RADIUS = {
    "reactor":           10,
    "research_reactor":  5,
    "enrichment":        10,
    "storage":           5,
    "other":             5,
}

# ---------------------------------------------------------------------------
# Severity thresholds
# Minimum normalized severity (0.0-10.0) to write a row to the alerts table.
# Events below these thresholds are stored in events but don't generate alerts.
# ---------------------------------------------------------------------------

MIN_SEVERITY = {
    "earthquake":        5.0,   # USGS magnitude
    "natural_hazard":    4.0,
    "conflict_battle":   3.0,   # normalized 0-10
    "conflict_explosion":3.0,
    "conflict_other":    2.0,
    "news_nuclear":      2.0,   # low -- surface broadly, tune down later
    "news_political":    3.0,
    "cyber_ics":         7.0,   # CVSS score
    "cyber_general":     8.0,
    "threat_advisory":   7.0,   # DHS NTAS -- bulletin floor
}

# Minimum relevance_score (0.0-1.0) for an event to appear in the digest.
# Events that clear MIN_SEVERITY but score below this are stored but suppressed.
# Tune this up if the digest is noisy; down if it feels empty.
MIN_RELEVANCE_SCORE = 0.30

# ---------------------------------------------------------------------------
# Feed: USGS Earthquake
# ---------------------------------------------------------------------------

USGS_FEED_URL = "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/all_day.geojson"

# ---------------------------------------------------------------------------
# Feed: NOAA / National Weather Service
# US-only active alerts. No authentication required.
# Only event types in ingest/noaa.py::RELEVANT_EVENTS are ingested.
# ---------------------------------------------------------------------------

NOAA_ALERTS_URL = "https://api.weather.gov/alerts/active"

# ---------------------------------------------------------------------------
# Feed: GDELT
# Themes to include -- pipe-delimited in GDELT source data.
# Keep this list broad; relevance scoring does the fine-grained filtering.
# Full theme list: http://data.gdeltproject.org/api/v2/guides/GDELT-Event_Codebook-V2.0.pdf
# ---------------------------------------------------------------------------

# Theme list used by GDELT Events 2.0 (geospatial conflict feed).
# Kept broad because geofence + severity threshold do the fine-grained filtering.
GDELT_THEMES = [
    "NUCLEAR",
    "WMD",
    "PROTEST",
    "MILITARY_ACTION",
    "TERROR",
    "ARMED_CONFLICT",
    "ENERGY",
    "CRISISLEX_CRISISLEXREC",
]

# Theme prefixes for the GKG news feed (file-based, no API rate limits).
# Kept narrow — GKG raw files have ~1,700 rows per 15-min window; broad themes
# match ~35% of global news. Nuclear-specific prefixes keep match rate ~1%.
GDELT_GKG_THEMES = [
    "NUCLEAR",
    "WMD",
    "ENV_NUCLEARPOWER",   # nuclear power plant events
    "RADIOLOGICAL",
    "DRONES",             # drone incidents, strikes, overflights
]

# Hours back to pull GKG files. Each file covers 15 minutes; 24h = 96 files
# (~710MB compressed). Dedup handles overlap across runs.
GDELT_LOOKBACK_HOURS = 24

# ---------------------------------------------------------------------------
# Feed: GDELT Events 2.0 (geospatial conflict bridge for ACLED)
# Disable this feed once ACLED Research tier access is granted to avoid
# duplicate proximity alerts from the same underlying conflict events.
# ---------------------------------------------------------------------------

# Hours back to pull GDELT Events files. Each file is ~57KB compressed;
# 24h = 96 files (~5.5MB). Session-based HTTP keeps download time under 30s.
GDELT_EVENTS_LOOKBACK_HOURS = 24

# Only ingest events with GoldsteinScale at or below this threshold.
# Scale runs -10 (max conflict) to +10 (max cooperation).
# -3 = meaningful material conflict; raises it to filter out minor events.
GDELT_EVENTS_MIN_GOLDSTEIN = -5.0

# Minimum cross-source mentions. Filters single-article noise events
# (GDELT's NLP misclassifies domestic/sporting events as conflict via aggressive language).
GDELT_EVENTS_MIN_MENTIONS = 5

# ---------------------------------------------------------------------------
# Feed: ACLED
# ---------------------------------------------------------------------------

ACLED_USERNAME  = os.environ.get("ACLED_USERNAME", "YOUR_EMAIL_HERE")
ACLED_PASSWORD  = os.environ.get("ACLED_PASSWORD", "YOUR_PASSWORD_HERE")
ACLED_TOKEN_URL = "https://acleddata.com/oauth/token"
ACLED_API_URL   = "https://acleddata.com/api/acled/read"

# How many days back to request from ACLED on each run.
# Overlap is intentional -- INSERT OR IGNORE deduplicates on source_id.
ACLED_LOOKBACK_DAYS = 2

# Event types to ingest -- maps to ACLED's event_type field values
ACLED_EVENT_TYPES = [
    "Battles",
    "Explosions/Remote violence",
    "Violence against civilians",
    "Strategic developments",
]

# ---------------------------------------------------------------------------
# Feed: ACLED CAST (Conflict Alert System — monthly subnational forecasts)
# Separate from ACLED events -- data is monthly aggregate forecasts, not
# individual incidents. Same credentials as ACLED_USERNAME / ACLED_PASSWORD.
# Data has ~12-month lag; used as a conflict risk context layer, not alerts.
# ---------------------------------------------------------------------------

# Calendar years to fetch. CAST currently available through early 2025.
# Add new years here as ACLED publishes new forecast periods.
ACLED_CAST_YEARS: list[int] = [2023, 2024, 2025]

# Minimum country-month total_forecast to appear in the digest risk section.
ACLED_CAST_MIN_FORECAST = 10

# ---------------------------------------------------------------------------
# Feed: NewsAPI
# Free tier: 100 requests/day, English-language, 1 month history.
# Register at newsapi.org for a free API key.
# ---------------------------------------------------------------------------

NEWSAPI_KEY            = os.environ.get("NEWSAPI_KEY", "YOUR_NEWSAPI_KEY_HERE")
NEWSAPI_LOOKBACK_HOURS = 48  # free tier has ~24h indexing delay; 48h window catches recent articles

# Each entry is an independent query run once per pipeline execution.
# Results are tagged with the query name for digest labeling and filtering.
# 8 queries = 8 of your 100 daily free-tier requests.
NEWSAPI_QUERIES = [
    {
        "name":       "nuclear_incident",
        "event_type": "news_nuclear",
        "q": (
            "(\"nuclear plant\" OR \"nuclear facility\" OR \"nuclear reactor\" OR "
            "\"nuclear material\" OR \"nuclear waste\" OR \"nuclear fuel\" OR "
            "\"nuclear site\" OR \"nuclear power plant\" OR \"nuclear complex\" OR "
            "\"nuclear security\" OR radiological) AND "
            "(attack OR explosion OR fire OR breach OR incident OR accident OR "
            "leak OR threat OR emergency OR shutdown OR evacuation) "
            "-medical -hospital -fracking"
        ),
    },
    {
        "name":       "nuclear_terror",
        "event_type": "news_nuclear",
        "q": (
            "\"dirty bomb\" OR \"nuclear terrorism\" OR \"radiological weapon\" OR "
            "\"nuclear device\" OR \"nuclear smuggling\" OR "
            "(nuclear AND terrorist) OR (radiological AND threat)"
        ),
    },
    {
        "name":       "wmd_smuggling",
        "event_type": "news_nuclear",
        "q": (
            "(uranium OR plutonium OR radioactive OR \"highly enriched\") AND "
            "(smuggle OR smuggling OR trafficking OR seized OR stolen OR theft OR "
            "\"border control\" OR interdicted)"
        ),
    },
    {
        "name":       "drone_nuclear",
        "event_type": "news_nuclear",
        "q": (
            "(drone OR UAV OR UAS OR \"unmanned aerial\") AND "
            "(nuclear OR \"power plant\" OR reactor OR military OR \"critical infrastructure\")"
        ),
    },
    {
        "name":       "iaea_safeguards",
        "event_type": "news_nuclear",
        "q": (
            "IAEA AND "
            "(safeguards OR inspection OR \"non-compliance\" OR \"access denied\" OR "
            "enrichment OR \"nuclear program\" OR \"Additional Protocol\" OR \"nuclear material\")"
        ),
    },
    {
        "name":       "nuclear_weapons",
        "event_type": "news_nuclear",
        "q": (
            "(\"nuclear weapon\" OR \"nuclear warhead\" OR \"nuclear test\" OR "
            "\"nuclear arsenal\" OR \"nuclear deterrent\" OR \"nuclear capability\") AND "
            "(threat OR test OR development OR proliferation OR deployment OR "
            "modernization OR buildup)"
        ),
    },
    {
        "name":       "facility_security",
        "event_type": "news_nuclear",
        "q": (
            "(\"nuclear plant\" OR \"nuclear facility\" OR \"nuclear site\" OR "
            "\"nuclear complex\" OR reactor) AND "
            "(intruder OR intrusion OR trespass OR \"perimeter breach\" OR "
            "\"unauthorized access\" OR \"forced entry\" OR lockdown OR "
            "\"security incident\" OR \"security alert\" OR \"suspicious\") "
            "-medical -hospital"
        ),
    },
    {
        "name":       "nuclear_insider",
        "event_type": "news_nuclear",
        "q": (
            "(\"nuclear plant\" OR \"nuclear facility\" OR \"nuclear program\" OR "
            "\"nuclear site\" OR \"nuclear weapon\") AND "
            "(arrested OR detained OR espionage OR sabotage OR \"insider threat\" OR "
            "\"security clearance\" OR dismissed OR spy OR theft OR "
            "\"unauthorized access\" OR \"internal investigation\") "
            "-medical -hospital"
        ),
    },
]

# ---------------------------------------------------------------------------
# Feed: NIST NVD
# Surfaces ICS/SCADA CVEs at publication time, before CISA adds them to KEV.
# Optional API key raises rate limit from 5 to 50 req/30s (daily use is fine
# without one, but register at nvd.nist.gov/developers if running more often).
# ---------------------------------------------------------------------------

NVD_API_KEY       = os.environ.get("NVD_API_KEY", "YOUR_NVD_API_KEY_HERE")
NVD_LOOKBACK_HOURS = 48  # covers NVD's typical 24h processing delay

# ---------------------------------------------------------------------------
# Feed: CISA KEV
# CISA KEV is low volume and highly curated -- ingest everything and let
# relevance scoring surface ICS-relevant entries in the digest.
# ---------------------------------------------------------------------------

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# ---------------------------------------------------------------------------
# LLM (Ollama) — optional digest summarization
# Requires Ollama running locally or as a Docker sidecar.
# Install: https://ollama.com  |  Pull model: ollama pull mistral-nemo
# Set OLLAMA_ENABLED=false to disable without removing the config.
# ---------------------------------------------------------------------------

OLLAMA_ENABLED = os.environ.get("OLLAMA_ENABLED", "true").lower() == "true"
OLLAMA_URL     = os.environ.get("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL   = os.environ.get("OLLAMA_MODEL", "mistral-nemo")

# ---------------------------------------------------------------------------
# Feed: Telegram (public channels via t.me/s/ web preview — no account needed)
# Add channel usernames without the @ sign.
# ---------------------------------------------------------------------------

TELEGRAM_CHANNELS: list[str] = [
    "OSINTdefender",
    "espyOSINT",
]
TELEGRAM_LOOKBACK_HOURS = 24

# ---------------------------------------------------------------------------
# Digest delivery
# ---------------------------------------------------------------------------

DIGEST_MODE = os.environ.get("DIGEST_MODE", "teams")  # 'teams' or 'email'

# How many hours back the digest looks for unsent alerts
DIGEST_LOOKBACK_HOURS = 24

# Microsoft Teams incoming webhook URL.
# Create via: Teams channel > ... > Workflows > "Post to a channel when a
# webhook request is received". Paste the generated URL here or set the env var.
TEAMS_WEBHOOK_URL = os.environ.get("TEAMS_WEBHOOK_URL", "YOUR_TEAMS_WEBHOOK_URL_HERE")

# Email settings (used when DIGEST_MODE = 'email')
DIGEST_RECIPIENTS = ["brosnan@nti.org"]
SMTP_HOST         = os.environ.get("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT         = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER         = os.environ.get("SMTP_USER", "YOUR_EMAIL_HERE")
SMTP_PASSWORD     = os.environ.get("SMTP_PASSWORD", "YOUR_APP_PASSWORD_HERE")
