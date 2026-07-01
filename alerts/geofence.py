"""
Checks ungeofenced events against all active sites using Haversine distance.
Writes matches to the alerts table and stamps events with geofenced_at.
"""
import sqlite3
from datetime import datetime, timezone

from haversine import haversine, Unit

import config


def _radius_for(site_type: str) -> float:
    return config.SITE_TYPE_RADIUS.get(site_type, config.DEFAULT_RADIUS_KM)


def run(conn: sqlite3.Connection) -> int:
    """Process all ungeofenced events. Returns count of new alerts."""
    sites = conn.execute(
        "SELECT site_id, lat, lon, site_type FROM sites WHERE operational = 1"
    ).fetchall()

    events = conn.execute(
        """
        SELECT event_id, event_type, lat, lon, severity
        FROM events
        WHERE geofenced_at IS NULL
          AND lat IS NOT NULL
          AND lon IS NOT NULL
        """
    ).fetchall()

    if not events:
        print("  Geofence: no unprocessed events.")
        return 0

    print(f"  Geofence: checking {len(events)} events against {len(sites)} sites...")

    alerts_inserted = 0
    now = datetime.now(timezone.utc).isoformat()

    for event_id, event_type, elat, elon, severity in events:
        min_sev = config.MIN_SEVERITY.get(event_type, 0.0)

        if severity is None or severity < min_sev:
            _stamp(conn, event_id, now)
            continue

        for site_id, slat, slon, site_type in sites:
            threshold_km = _radius_for(site_type)
            distance_km = haversine((elat, elon), (slat, slon), unit=Unit.KILOMETERS)

            if distance_km <= threshold_km:
                conn.execute(
                    """
                    INSERT INTO alerts (event_id, site_id, distance_km, threshold_km)
                    VALUES (?, ?, ?, ?)
                    """,
                    (event_id, site_id, round(distance_km, 2), threshold_km),
                )
                alerts_inserted += 1

        _stamp(conn, event_id, now)

    conn.commit()
    return alerts_inserted


def _stamp(conn: sqlite3.Connection, event_id: int, timestamp: str) -> None:
    conn.execute(
        "UPDATE events SET geofenced_at = ? WHERE event_id = ?",
        (timestamp, event_id),
    )
