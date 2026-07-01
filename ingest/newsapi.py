"""
Fetches nuclear security and terrorism-related news from NewsAPI.
Runs each query profile from config.NEWSAPI_QUERIES independently.
No coordinates -- events skip geofence and surface in a dedicated digest section.

Free tier limits: 100 requests/day, English-language, 1 month history.
Register at newsapi.org for a free API key.
"""
import sqlite3
from datetime import datetime, timezone, timedelta

import requests

import config

_ENDPOINT = "https://newsapi.org/v2/everything"


def fetch(conn: sqlite3.Connection) -> list[dict]:
    if config.NEWSAPI_KEY == "YOUR_NEWSAPI_KEY_HERE":
        print("  NewsAPI: skipping -- no API key configured (add NEWSAPI_KEY to .env)")
        _log(conn, "error", 0, "No API key configured")
        return []

    from_dt = (
        datetime.now(timezone.utc) - timedelta(hours=config.NEWSAPI_LOOKBACK_HOURS)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")

    seen_urls: set[str] = set()
    all_articles: list[dict] = []

    for profile in config.NEWSAPI_QUERIES:
        try:
            response = requests.get(
                _ENDPOINT,
                params={
                    "q":        profile["q"],
                    "from":     from_dt,
                    "language": "en",
                    "sortBy":   "publishedAt",
                    "pageSize": 100,
                    "apiKey":   config.NEWSAPI_KEY,
                },
                timeout=30,
            )

            if response.status_code == 401:
                print("  NewsAPI: invalid API key")
                _log(conn, "error", 0, "401 invalid API key")
                return []

            if response.status_code == 426:
                print("  NewsAPI: free tier limit reached for this query")
                _log(conn, "error", len(all_articles), "426 upgrade required")
                break

            response.raise_for_status()
            articles = response.json().get("articles") or []

            new_in_profile = 0
            for article in articles:
                url = (article.get("url") or "").strip()
                if not url or url in seen_urls:
                    continue
                seen_urls.add(url)
                article["_query_name"]  = profile["name"]
                article["_event_type"]  = profile["event_type"]
                all_articles.append(article)
                new_in_profile += 1

            print(f"  NewsAPI [{profile['name']}]: {new_in_profile} articles")

        except Exception as e:
            print(f"  NewsAPI [{profile['name']}]: error — {e}")
            _log(conn, "error", len(all_articles), str(e))
            raise

    _log(conn, "success" if all_articles else "empty", len(all_articles))
    print(f"  NewsAPI total: {len(all_articles)} unique articles")
    return all_articles


def _log(conn: sqlite3.Connection, status: str, count: int, error: str | None = None) -> None:
    conn.execute(
        "INSERT INTO feed_runs (source, status, events_ingested, error_message) VALUES (?, ?, ?, ?)",
        ("newsapi", status, count, error),
    )
    conn.commit()
