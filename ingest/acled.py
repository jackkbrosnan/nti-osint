"""
Fetches ACLED armed conflict events using OAuth 2.0 Bearer token authentication.
Requests a fresh access token on each run (tokens are valid 24 hours).
Requires ACLED_USERNAME and ACLED_PASSWORD in .env or environment.

Register at acleddata.com to get credentials.
"""
import sqlite3
import urllib.parse
from datetime import datetime, timezone, timedelta

import requests

import config


def _get_token() -> str:
    """Exchange credentials for a Bearer access token."""
    response = requests.post(
        config.ACLED_TOKEN_URL,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        data={
            "username":   config.ACLED_USERNAME,
            "password":   config.ACLED_PASSWORD,
            "grant_type": "password",
            "client_id":  "acled",
            "scope":      "authenticated",
        },
        timeout=30,
    )
    response.raise_for_status()
    return response.json()["access_token"]


def fetch(conn: sqlite3.Connection) -> list[dict]:
    if config.ACLED_USERNAME == "YOUR_EMAIL_HERE":
        print("  ACLED: skipping -- no credentials configured (add ACLED_USERNAME / ACLED_PASSWORD to .env)")
        _log(conn, "error", 0, "No credentials configured")
        return []

    end_date   = datetime.now(timezone.utc).date()
    start_date = end_date - timedelta(days=config.ACLED_LOOKBACK_DAYS)

    try:
        token = _get_token()
    except Exception as e:
        _log(conn, "error", 0, f"Token request failed: {e}")
        raise

    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type":  "application/json",
    }

    # ACLED multi-value OR syntax uses literal colons/equals which requests would
    # percent-encode if passed via params — build event_type into the URL directly.
    event_type_str = ":OR:event_type=".join(
        urllib.parse.quote(t, safe="/:") for t in config.ACLED_EVENT_TYPES
    )
    fields = ("event_id_cnty|event_date|event_type|sub_event_type|"
              "country|location|latitude|longitude|fatalities|notes|source")

    records = []
    page    = 1
    limit   = 500

    while True:
        safe_params = urllib.parse.urlencode({
            "event_date":       f"{start_date}|{end_date}",
            "event_date_where": "BETWEEN",
            "fields":           fields,
            "limit":            limit,
            "page":             page,
        })
        url = f"{config.ACLED_API_URL}?{safe_params}&event_type={event_type_str}"

        try:
            response = requests.get(
                url,
                headers=headers,
                timeout=30,
            )
            if response.status_code == 403:
                msg = "403 Access denied -- account may need Research tier access"
                print(f"  ACLED: {msg}")
                _log(conn, "error", 0, msg)
                return []
            response.raise_for_status()
            data = response.json()
        except Exception as e:
            _log(conn, "error", len(records), str(e))
            raise

        # ACLED returns an app-level status even on HTTP 200
        app_status = data.get("status")
        if app_status is not None and app_status != 200:
            msg = f"API status {app_status}: {data.get('message', 'unknown error')}"
            print(f"  ACLED: {msg}")
            _log(conn, "error", 0, msg)
            return []

        batch = data.get("data") or []
        records.extend(batch)

        if len(batch) < limit:
            break
        page += 1

    _log(conn, "success" if records else "empty", len(records))
    print(f"  ACLED: fetched {len(records)} events ({start_date} to {end_date})")
    return records


def _log(conn: sqlite3.Connection, status: str, count: int, error: str | None = None) -> None:
    conn.execute(
        "INSERT INTO feed_runs (source, status, events_ingested, error_message) VALUES (?, ?, ?, ?)",
        ("acled", status, count, error),
    )
    conn.commit()
