"""
Fetches recent HIGH/CRITICAL CVEs from the NIST National Vulnerability Database.

Complements CISA KEV by surfacing ICS/SCADA CVEs at publication time, before
they are confirmed as actively exploited and added to KEV. The digest deduplicates
against KEV so the same CVE is never shown in both sections.

Rate limits (without API key): 5 requests / 30 seconds.
Rate limits (with NVD_API_KEY):  50 requests / 30 seconds.
A single lookback query stays well within unauthenticated limits.
"""
import sqlite3
from datetime import datetime, timezone, timedelta

import requests

import config

_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def fetch(conn: sqlite3.Connection) -> list[dict]:
    now       = datetime.now(timezone.utc)
    pub_start = (now - timedelta(hours=config.NVD_LOOKBACK_HOURS)).strftime("%Y-%m-%dT%H:%M:%S.000")
    pub_end   = now.strftime("%Y-%m-%dT%H:%M:%S.000")

    headers = {}
    if config.NVD_API_KEY and config.NVD_API_KEY != "YOUR_NVD_API_KEY_HERE":
        headers["apiKey"] = config.NVD_API_KEY

    all_vulns: list[dict] = []
    seen_ids: set[str] = set()
    try:
        # NVD API 2.0 accepts only one severity value per request
        for severity in ("CRITICAL", "HIGH"):
            params = {
                "pubStartDate":   pub_start,
                "pubEndDate":     pub_end,
                "cvssV3Severity": severity,
                "resultsPerPage": 2000,
                "startIndex":     0,
            }
            while True:
                response = requests.get(_API_URL, params=params, headers=headers, timeout=30)
                response.raise_for_status()
                data = response.json()

                batch = data.get("vulnerabilities") or []
                for v in batch:
                    cve_id = v.get("cve", {}).get("id", "")
                    if cve_id not in seen_ids:
                        seen_ids.add(cve_id)
                        all_vulns.append(v)

                total = data.get("totalResults", 0)
                if params["startIndex"] + len(batch) >= total:
                    break
                params["startIndex"] += len(batch)

        _log(conn, "success" if all_vulns else "empty", len(all_vulns))
        print(f"  NVD: {len(all_vulns)} HIGH/CRITICAL CVEs published in last {config.NVD_LOOKBACK_HOURS}h")
        return all_vulns

    except Exception as e:
        _log(conn, "error", 0, str(e))
        raise


def _log(conn: sqlite3.Connection, status: str, count: int, error: str | None = None) -> None:
    conn.execute(
        "INSERT INTO feed_runs (source, status, events_ingested, error_message) VALUES (?, ?, ?, ?)",
        ("nvd", status, count, error),
    )
    conn.commit()
