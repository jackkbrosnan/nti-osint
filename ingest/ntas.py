"""
Fetches DHS National Terrorism Advisory System (NTAS) alerts.

Two XML endpoints:
  DISCRETE:     https://www.dhs.gov/ntas/1.1/alerts.xml   (active alerts only)
  CONSOLIDATED: https://www.dhs.gov/ntas/1.1/feed.xml     (active + recent)

Both return <alerts><alert>...</alert></alerts> XML. The feed is normally
empty — NTAS issues roughly 5-15 advisories per year. When an alert IS
active, it should appear at the top of the digest above all other sections.

NTAS 1.1 child element names are not published in a schema. The parser
tries multiple known field name variants for each logical field so it is
robust to minor DHS schema changes.
"""
import sqlite3
import xml.etree.ElementTree as ET

import requests

_FEED_URL = "https://www.dhs.gov/ntas/1.1/feed.xml"

# NTAS alert type → normalized severity
_TYPE_SEVERITY = {
    "bulletin":        7.0,
    "elevated":        8.5,
    "elevated threat": 8.5,
    "imminent":        10.0,
    "imminent threat": 10.0,
}

def fetch(conn: sqlite3.Connection) -> list[dict]:
    try:
        response = requests.get(_FEED_URL, timeout=30)
        response.raise_for_status()

        root = ET.fromstring(response.text)
        alerts = root.findall("alert")

        _log(conn, "success" if alerts else "empty", len(alerts))
        print(f"  NTAS: {len(alerts)} active alert(s)")
        return [_element_to_dict(a) for a in alerts]

    except ET.ParseError as e:
        _log(conn, "error", 0, f"XML parse error: {e}")
        raise
    except Exception as e:
        _log(conn, "error", 0, str(e))
        raise


def _element_to_dict(el: ET.Element) -> dict:
    """Flatten an <alert> element to a dict, normalizing field name variants."""
    def get(*names: str) -> str:
        for name in names:
            node = el.find(name)
            if node is not None and node.text:
                return node.text.strip()
        return ""

    return {
        "id":          get("id", "alertId", "alert_id", "ID"),
        "alert_type":  get("type", "alertType", "alert_type", "Type"),
        "issued":      get("issued", "issueDate", "dateIssued", "lastUpdated", "publishedDate"),
        "expires":     get("expires", "expirationDate", "dateExpires", "expiration"),
        "headline":    get("headline", "title", "Title", "Headline"),
        "summary":     get("summary", "body", "description", "content", "Summary"),
        "url":         get("url", "link", "moreInfo", "URL"),
    }


def _log(conn: sqlite3.Connection, status: str, count: int, error: str | None = None) -> None:
    conn.execute(
        "INSERT INTO feed_runs (source, status, events_ingested, error_message) VALUES (?, ?, ?, ?)",
        ("ntas", status, count, error),
    )
    conn.commit()
