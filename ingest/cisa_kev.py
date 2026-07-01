"""
Fetches the CISA Known Exploited Vulnerabilities catalog.
No authentication required. Single JSON download, no pagination.
Events are non-geospatial -- they skip geofence and surface directly in the digest.
"""
import sqlite3

import requests

import config


def fetch(conn: sqlite3.Connection) -> list[dict]:
    try:
        response = requests.get(config.CISA_KEV_URL, timeout=30)
        response.raise_for_status()
        vulns = response.json().get("vulnerabilities", [])
        _log(conn, "success", len(vulns))
        print(f"  CISA KEV: fetched {len(vulns)} vulnerabilities")
        return vulns
    except Exception as e:
        _log(conn, "error", 0, str(e))
        raise


def _log(conn: sqlite3.Connection, status: str, count: int, error: str | None = None) -> None:
    conn.execute(
        "INSERT INTO feed_runs (source, status, events_ingested, error_message) VALUES (?, ?, ?, ?)",
        ("cisa_kev", status, count, error),
    )
    conn.commit()
