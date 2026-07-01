"""
Fetches GDELT Events 2.0 geospatial conflict data for proximity alerting.

Downloads 15-minute update files going back GDELT_EVENTS_LOOKBACK_HOURS.
Files are ~57KB compressed each; a 24h lookback fetches ~96 files (~5.5MB).
A requests Session reuses the TCP connection so per-file overhead is minimal.

Noise filtering: GDELT's NLP miscodes sports/entertainment content as conflict
when combative language appears. Filters applied in order:
  1. QuadClass=4 (material conflict) OR EventRootCode in _CONFLICT_ROOT
  2. GoldsteinScale <= GDELT_EVENTS_MIN_GOLDSTEIN (conflict intensity floor)
  3. NumMentions >= GDELT_EVENTS_MIN_MENTIONS (cross-source confirmation)
  4. At least one actor must have a GDELT type code (MIL/GOV/REB/COP etc.)
     — events where neither actor is typed are almost always NLP miscodings.

GDELT Events 2.0 column layout (61 columns, tab-separated):
  0  GlobalEventID
  6  Actor1Name
 12  Actor1Type1Code  (MIL, GOV, REB, COP, CVL etc. — empty if untyped)
 16  Actor2Name
 22  Actor2Type1Code  (same vocab as Actor1Type1Code)
 26  EventCode        (full CAMEO code)
 28  EventRootCode    (numeric root: 14-20 = conflict/coercion range)
 29  QuadClass        (1=verbal coop, 2=material coop, 3=verbal conf, 4=material conf)
 30  GoldsteinScale   (-10 to +10; more negative = more conflictual)
 31  NumMentions
 52  ActionGeo_FullName
 53  ActionGeo_CountryCode
 56  ActionGeo_Lat
 57  ActionGeo_Long
 59  DATEADDED        (YYYYMMDDHHMMSS)
 60  SOURCEURL
"""
import io
import sqlite3
import zipfile
from datetime import datetime, timezone, timedelta

import requests

import config

_BASE_URL    = "http://data.gdeltproject.org/gdeltv2/{ts}.export.CSV.zip"
_HEADERS     = {"User-Agent": "NTI OSINT Pipeline (brosnan@nti.org)"}

# Only material conflict (QuadClass=4) and the subset of verbal conflict
# root codes that indicate force/coercion rather than rhetorical dispute.
_CONFLICT_ROOT = {"14", "15", "17", "18", "19", "20"}


def fetch(conn: sqlite3.Connection) -> list[dict]:
    urls = _build_urls(config.GDELT_EVENTS_LOOKBACK_HOURS)

    all_rows: list[dict] = []
    errors = 0

    with requests.Session() as session:
        session.headers.update(_HEADERS)
        for url in urls:
            try:
                resp = session.get(url, timeout=30)
                if resp.status_code == 404:
                    continue  # file not yet published (future timestamp)
                resp.raise_for_status()
                rows = _parse_and_filter(resp.content)
                all_rows.extend(rows)
            except Exception as e:
                errors += 1
                if errors > 5:
                    _log(conn, "error", len(all_rows), f"Too many file errors: {e}")
                    raise

    _log(conn, "success" if all_rows else "empty", len(all_rows))
    print(f"  GDELT Events: {len(urls)} files checked, {len(all_rows)} conflict events with coordinates")
    return all_rows


def _build_urls(lookback_hours: int) -> list[str]:
    """Generate GDELT Events 2.0 file URLs for the lookback window."""
    now = datetime.now(timezone.utc)
    # Round down to the last completed 15-minute boundary
    minutes = (now.minute // 15) * 15
    latest = now.replace(minute=minutes, second=0, microsecond=0)

    urls = []
    t = latest
    for _ in range(lookback_hours * 4):
        urls.append(_BASE_URL.format(ts=t.strftime("%Y%m%d%H%M%S")))
        t -= timedelta(minutes=15)
    return urls


def _parse_and_filter(content: bytes) -> list[dict]:
    """Unzip and return rows matching conflict criteria."""
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as zf:
            text = zf.read(zf.namelist()[0]).decode("utf-8")
    except Exception:
        return []

    rows = []
    for line in text.splitlines():
        cols = line.split("\t")
        if len(cols) < 61:
            continue

        quad_class  = cols[29]
        event_root  = cols[28]
        goldstein   = cols[30]
        action_lat  = cols[56]
        action_lon  = cols[57]
        num_mentions = cols[31]

        # Material conflict only (QuadClass=4), or known conflict root codes
        if quad_class != "4" and event_root not in _CONFLICT_ROOT:
            continue

        # Minimum conflict intensity and cross-source confirmation
        try:
            if float(goldstein) > config.GDELT_EVENTS_MIN_GOLDSTEIN:
                continue
            if int(num_mentions) < config.GDELT_EVENTS_MIN_MENTIONS:
                continue
        except (ValueError, TypeError):
            continue

        # Must have a usable ActionGeo coordinate
        if not action_lat or not action_lon:
            continue
        try:
            float(action_lat)
            float(action_lon)
        except ValueError:
            continue

        # Require at least one actor to have a GDELT type code (MIL, GOV, REB, etc.).
        # Events where neither actor is typed are almost always NLP miscodings of
        # sports/entertainment content rather than genuine political conflict.
        if not cols[12].strip() and not cols[22].strip():
            continue

        rows.append({
            "event_id":    cols[0],
            "actor1":      cols[6],
            "actor2":      cols[16],
            "event_code":  cols[26],
            "event_root":  cols[28],
            "quad_class":  cols[29],
            "goldstein":   cols[30],
            "mentions":    cols[31],
            "location":    cols[52],
            "country":     cols[53],
            "lat":         cols[56],
            "lon":         cols[57],
            "date_added":  cols[59],
            "url":         cols[60],
        })
    return rows


def _log(conn: sqlite3.Connection, status: str, count: int, error: str | None = None) -> None:
    conn.execute(
        "INSERT INTO feed_runs (source, status, events_ingested, error_message) VALUES (?, ?, ?, ?)",
        ("gdelt_events", status, count, error),
    )
    conn.commit()
