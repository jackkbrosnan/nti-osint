"""
Fetches active NWS weather alerts relevant to nuclear facility proximity.
US coverage only. Events with polygon geometry are geofenced against
nuclear sites; events without geometry are stored but skip geofencing.

No authentication required. NOAA requires a descriptive User-Agent header.
"""
import sqlite3

import requests

import config

_ALERTS_URL = "https://api.weather.gov/alerts/active"
_HEADERS    = {"User-Agent": "NTI OSINT Pipeline (brosnan@nti.org)"}

# NWS event types worth ingesting for nuclear facility context.
# Tornado Warning and Flash Flood Emergency are included because the
# geofence step handles proximity filtering — only alerts near actual
# sites generate proximity alerts.
RELEVANT_EVENTS = {
    "Tsunami Warning",
    "Tsunami Watch",
    "Tsunami Advisory",
    "Tsunami Information Statement",
    "Hurricane Warning",
    "Hurricane Watch",
    "Tropical Storm Warning",
    "Tropical Storm Watch",
    "Extreme Wind Warning",
    "Flash Flood Emergency",
    "Tornado Warning",
    "Nuclear Power Plant Warning",
    "Radiological Hazard Warning",
    "Shelter-In-Place Warning",
    "Evacuation Immediate",
}


def fetch(conn: sqlite3.Connection) -> list[dict]:
    try:
        response = requests.get(
            _ALERTS_URL,
            params={"status": "actual", "message_type": "alert"},
            headers=_HEADERS,
            timeout=30,
        )
        response.raise_for_status()
        features = response.json().get("features") or []

        relevant = [
            f for f in features
            if f.get("properties", {}).get("event") in RELEVANT_EVENTS
        ]

        _log(conn, "success" if relevant else "empty", len(relevant))
        print(f"  NOAA: {len(features)} active alerts, {len(relevant)} relevant")
        return relevant

    except Exception as e:
        _log(conn, "error", 0, str(e))
        raise


def _log(conn: sqlite3.Connection, status: str, count: int, error: str | None = None) -> None:
    conn.execute(
        "INSERT INTO feed_runs (source, status, events_ingested, error_message) VALUES (?, ?, ?, ?)",
        ("noaa", status, count, error),
    )
    conn.commit()
