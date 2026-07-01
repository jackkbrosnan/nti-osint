"""
Fetches the USGS real-time earthquake GeoJSON feed.
Returns raw feature dicts; normalization is handled by normalize/normalizer.py.
"""
import sqlite3

import requests

import config


def fetch(conn: sqlite3.Connection) -> list[dict]:
    try:
        response = requests.get(config.USGS_FEED_URL, timeout=30)
        response.raise_for_status()
        features = response.json().get("features", [])
        _log(conn, "success", len(features))
        print(f"  USGS: fetched {len(features)} features")
        return features
    except Exception as e:
        _log(conn, "error", 0, str(e))
        raise


def _log(conn: sqlite3.Connection, status: str, count: int, error: str | None = None) -> None:
    conn.execute(
        "INSERT INTO feed_runs (source, status, events_ingested, error_message) VALUES (?, ?, ?, ?)",
        ("usgs", status, count, error),
    )
    conn.commit()
