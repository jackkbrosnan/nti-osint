"""
Fetches nuclear-relevant news articles from GDELT Global Knowledge Graph (GKG) 2.0.

Downloads 15-minute GKG CSV files directly from data.gdeltproject.org — the same
infrastructure as gdelt_events.py — bypassing the DOC API entirely. This eliminates
the rate-limit and empty-response failures that plagued the API approach, and removes
the 250-record cap.

Trade-off: GKG files do not include article titles, only the outlet name
(SourceCommonName) and URL. The outlet name is used as the display label in the
digest. Articles are still clickable; the full text is one click away.

GKG 2.0 column layout (27 columns, tab-separated, no header):
  1   DATE                     YYYYMMDDHHMMSS
  2   SourceCollectionIdentifier  1-5=English, 6=Non-English
  3   SourceCommonName         Outlet name (e.g. "Reuters")
  4   DocumentIdentifier       Article URL
  8   V2Themes                 "THEME,offset;THEME,offset;..."
  15  V2Tone                   "tone,pos,neg,..." (first value = overall tone)
"""
import io
import sqlite3
import zipfile
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse

import requests

import config

_BASE_URL = "http://data.gdeltproject.org/gdeltv2/{ts}.gkg.csv.zip"
_HEADERS  = {"User-Agent": "NTI OSINT Pipeline (brosnan@nti.org)"}

_COL_DATE     = 1
_COL_SRC_COL  = 2   # SourceCollectionIdentifier
_COL_SRC_NAME = 3   # SourceCommonName
_COL_URL      = 4   # DocumentIdentifier
_COL_V2THEMES = 8
_MIN_COLS     = 16  # rows with fewer columns are malformed


def fetch(conn: sqlite3.Connection) -> list[dict]:
    urls          = _build_urls(config.GDELT_LOOKBACK_HOURS)
    target_themes = [t.upper() for t in config.GDELT_GKG_THEMES]

    articles:  list[dict] = []
    seen_urls: set[str]   = set()
    errors = 0

    with requests.Session() as session:
        session.headers.update(_HEADERS)
        for url in urls:
            try:
                resp = session.get(url, timeout=30)
                if resp.status_code == 404:
                    continue  # file not yet published
                resp.raise_for_status()
                for article in _parse_and_filter(resp.content, target_themes):
                    if article["url"] not in seen_urls:
                        seen_urls.add(article["url"])
                        articles.append(article)
            except Exception as e:
                errors += 1
                if errors > 5:
                    _log(conn, "error", len(articles), f"Too many file errors: {e}")
                    raise

    _log(conn, "success" if articles else "empty", len(articles))
    print(f"  GDELT GKG: {len(urls)} files, {len(articles)} relevant articles")
    return articles


def _build_urls(lookback_hours: int) -> list[str]:
    now     = datetime.now(timezone.utc)
    minutes = (now.minute // 15) * 15
    latest  = now.replace(minute=minutes, second=0, microsecond=0)

    urls = []
    t = latest
    for _ in range(lookback_hours * 4):
        urls.append(_BASE_URL.format(ts=t.strftime("%Y%m%d%H%M%S")))
        t -= timedelta(minutes=15)
    return urls


def _parse_and_filter(content: bytes, target_themes: list[str]) -> list[dict]:
    articles = []
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as zf:
            text = zf.read(zf.namelist()[0]).decode("utf-8", errors="replace")
    except Exception:
        return []

    for line in text.splitlines():
        cols = line.split("\t")
        if len(cols) < _MIN_COLS:
            continue

        v2themes = cols[_COL_V2THEMES]
        if not _themes_match(v2themes, target_themes):
            continue

        url = cols[_COL_URL].strip()
        if not url or not url.startswith("http"):
            continue

        date_raw = cols[_COL_DATE].strip()   # "20260616120000"
        if len(date_raw) != 14:
            continue
        seendate = f"{date_raw[:8]}T{date_raw[8:]}Z"  # → "20260616T120000Z"

        src_col  = cols[_COL_SRC_COL].strip()
        src_name = cols[_COL_SRC_NAME].strip()
        language = "Non-English" if src_col == "6" else "English"

        try:
            domain = urlparse(url).netloc
        except Exception:
            domain = ""

        articles.append({
            "url":           url,
            "title":         src_name or domain,
            "seendate":      seendate,
            "domain":        domain,
            "language":      language,
            "sourcecountry": "",
        })

    return articles


def _themes_match(v2themes: str, target_themes: list[str]) -> bool:
    """True if any article theme starts with any of our target theme prefixes."""
    if not v2themes:
        return False
    article_themes = {
        part.split(",")[0].strip().upper()
        for part in v2themes.split(";")
        if part.strip()
    }
    return any(
        any(at.startswith(target) for at in article_themes)
        for target in target_themes
    )


def _log(conn: sqlite3.Connection, status: str, count: int, error: str | None = None) -> None:
    conn.execute(
        "INSERT INTO feed_runs (source, status, events_ingested, error_message) VALUES (?, ?, ?, ?)",
        ("gdelt", status, count, error),
    )
    conn.commit()
