#!/usr/bin/env python3
"""
Pipeline orchestrator. Runs ingest -> normalize -> geofence -> digest in sequence.
Intended to be called by cron or Windows Task Scheduler once daily.

Usage:
    python run.py               # full run with digest delivery
    python run.py --no-digest   # ingest and geofence only, skip delivery
    python run.py --dry-run     # ingest and geofence, print digest without sending
"""
import argparse
import sqlite3
import sys
import traceback
from datetime import datetime, timezone

import config
from alerts import geofence
from digest import digest
from ingest import acled, acled_cast, cisa_kev, gdelt, gdelt_events, newsapi, noaa, ntas, nvd, telegram, usgs
from normalize import normalizer


def _run_feed(label: str, fetch_fn, normalize_fn, conn, unit: str = "events") -> int:
    """Run one ingest feed; return inserted count. Prints warning and returns 0 on error."""
    print(f"\n[{label}]")
    try:
        raw    = fetch_fn(conn)
        events = [normalize_fn(r) for r in raw]
        inserted = normalizer.insert_events(events, conn)
        print(f"  Normalized: {inserted} new {unit} ({len(events) - inserted} already in DB)")
        return inserted
    except Exception:
        print(f"  [{label}] feed failed -- skipping (see traceback below)", file=sys.stderr)
        traceback.print_exc(file=sys.stderr)
        return 0


def run_pipeline(send_digest: bool = True, dry_run: bool = False) -> None:
    started = datetime.now(timezone.utc)
    print(f"[{started.strftime('%Y-%m-%d %H:%M UTC')}] NTI OSINT pipeline starting")

    conn = sqlite3.connect(config.DB_PATH)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")

    try:
        _run_feed("USGS",         usgs.fetch,         normalizer.normalize_usgs,         conn)
        _run_feed("NOAA",         noaa.fetch,         normalizer.normalize_noaa,         conn, unit="alerts")
        _run_feed("ACLED",        acled.fetch,        normalizer.normalize_acled,        conn)

        print("\n[ACLED CAST]")
        try:
            acled_cast.fetch(conn)
        except Exception:
            print("  [ACLED CAST] feed failed -- skipping (see traceback below)", file=sys.stderr)
            traceback.print_exc(file=sys.stderr)

        _run_feed("GDELT Events", gdelt_events.fetch, normalizer.normalize_gdelt_events, conn)
        _run_feed("GDELT",        gdelt.fetch,        normalizer.normalize_gdelt,        conn, unit="articles")
        _run_feed("NewsAPI",      newsapi.fetch,      normalizer.normalize_newsapi,      conn, unit="articles")
        _run_feed("NVD",          nvd.fetch,          normalizer.normalize_nvd,          conn, unit="ICS CVEs")
        _run_feed("NTAS",         ntas.fetch,         normalizer.normalize_ntas,         conn, unit="advisory(s)")
        _run_feed("CISA KEV",     cisa_kev.fetch,     normalizer.normalize_cisa_kev,     conn, unit="CVEs")
        _run_feed("Telegram",     telegram.fetch,     normalizer.normalize_telegram,     conn, unit="posts")

        print("\n[Geofence]")
        alert_count = geofence.run(conn)
        print(f"  Alerts generated: {alert_count}")

        if dry_run:
            from digest import llm
            print("\n[Digest — dry run]")
            pending          = digest._fetch_pending(conn)
            kev_entries      = digest._fetch_cisa_kev(conn)
            news_articles    = digest._fetch_gdelt_news(conn)
            newsapi_articles = digest._fetch_newsapi(conn)
            ntas_advisories  = digest._fetch_ntas(conn)
            nvd_entries      = digest._fetch_nvd(conn)
            cast_risk        = digest._fetch_cast_risk(conn)
            summary: str | None = None
            if llm.is_available():
                summary = llm.threat_assessment(
                    pending, newsapi_articles, news_articles, ntas_advisories, nvd_entries,
                    cast_risk=cast_risk,
                )
            print(digest._build_text_body(
                pending, kev_entries, news_articles, newsapi_articles,
                ntas_advisories, nvd_entries, started.strftime("%Y-%m-%d %H:%M UTC"),
                summary, cast_risk,
            ))
        elif send_digest:
            print("\n[Digest]")
            sent = digest.run(conn)
            print(f"  Delivered: {sent} alert(s)")
        else:
            print("\n[Digest] Skipped (--no-digest)")

    except Exception:
        print("\nPipeline error:", file=sys.stderr)
        traceback.print_exc()
        conn.close()
        sys.exit(1)

    conn.close()
    elapsed = (datetime.now(timezone.utc) - started).total_seconds()
    print(f"\nDone in {elapsed:.1f}s")


def main() -> None:
    parser = argparse.ArgumentParser(description="NTI OSINT pipeline runner")
    parser.add_argument("--no-digest", action="store_true", help="Skip digest delivery")
    parser.add_argument("--dry-run",   action="store_true", help="Print digest without sending")
    args = parser.parse_args()

    run_pipeline(
        send_digest=not args.no_digest,
        dry_run=args.dry_run,
    )


if __name__ == "__main__":
    main()
