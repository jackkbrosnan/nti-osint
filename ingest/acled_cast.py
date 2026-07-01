"""
Fetches ACLED CAST monthly conflict forecasts for countries hosting nuclear sites.
Data goes into cast_forecasts table directly — it is not an event feed and does not
go through normalize/geofence. Used as a conflict risk context layer in the digest.

CAST data has the same ~12-month lag as ACLED event data. It is most useful as a
baseline risk indicator showing which countries/regions have elevated conflict
forecasts, not as a real-time alert source.
"""
import sqlite3
import urllib.parse

import requests

import config
from ingest.acled import _get_token

_CAST_URL = "https://acleddata.com/api/cast/read"

# Country name corrections: sites table uses these names; ACLED CAST uses the mapped names.
_COUNTRY_MAP = {
    "United States of America": "United States",
}

_MONTH_NUM = {
    "January": 1, "February": 2, "March": 3, "April": 4,
    "May": 5, "June": 6, "July": 7, "August": 8,
    "September": 9, "October": 10, "November": 11, "December": 12,
}


def fetch(conn: sqlite3.Connection) -> int:
    if config.ACLED_USERNAME == "YOUR_EMAIL_HERE":
        print("  ACLED CAST: skipping — no credentials configured")
        return 0

    # Create table if this is a pre-migration DB
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS cast_forecasts (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            country          TEXT    NOT NULL,
            admin1           TEXT    NOT NULL,
            year             INTEGER NOT NULL,
            month_num        INTEGER NOT NULL,
            month_name       TEXT    NOT NULL,
            total_forecast   INTEGER DEFAULT 0,
            battles_forecast INTEGER DEFAULT 0,
            erv_forecast     INTEGER DEFAULT 0,
            vac_forecast     INTEGER DEFAULT 0,
            total_observed   INTEGER,
            fetched_at       TEXT    DEFAULT (datetime('now')),
            UNIQUE(country, admin1, year, month_num)
        );
        CREATE INDEX IF NOT EXISTS idx_cast_country_period
            ON cast_forecasts(country, year, month_num);
    """)

    countries = [
        row[0] for row in conn.execute(
            "SELECT DISTINCT country FROM sites WHERE country IS NOT NULL ORDER BY country"
        ).fetchall()
    ]

    if not countries:
        print("  ACLED CAST: no countries in sites table")
        return 0

    try:
        token = _get_token()
    except Exception as e:
        print(f"  ACLED CAST: token error: {e}")
        return 0

    headers = {"Authorization": f"Bearer {token}"}
    total_inserted = 0

    for country in countries:
        country = _COUNTRY_MAP.get(country, country)
        country_encoded = urllib.parse.quote(country, safe="")
        for year in config.ACLED_CAST_YEARS:
            page = 1
            while True:
                safe_params = urllib.parse.urlencode(
                    {"year": year, "limit": 500, "page": page}
                )
                url = f"{_CAST_URL}?{safe_params}&country={country_encoded}"

                try:
                    r = requests.get(url, headers=headers, timeout=30)
                    r.raise_for_status()
                    rows = r.json().get("data") or []
                except Exception as e:
                    print(f"  ACLED CAST: error {country} {year}: {e}")
                    break

                for row in rows:
                    month_name = row.get("month", "")
                    month_num  = _MONTH_NUM.get(month_name, 0)
                    if not month_num:
                        continue
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO cast_forecasts
                            (country, admin1, year, month_num, month_name,
                             total_forecast, battles_forecast, erv_forecast,
                             vac_forecast, total_observed)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            row.get("country", ""),
                            row.get("admin1", ""),
                            row.get("year", year),
                            month_num,
                            month_name,
                            row.get("total_forecast") or 0,
                            row.get("battles_forecast") or 0,
                            row.get("erv_forecast") or 0,
                            row.get("vac_forecast") or 0,
                            row.get("total_observed"),
                        ),
                    )
                    total_inserted += conn.execute("SELECT changes()").fetchone()[0]

                if len(rows) < 500:
                    break
                page += 1

    conn.commit()
    print(f"  ACLED CAST: {total_inserted} new forecast rows")
    return total_inserted
