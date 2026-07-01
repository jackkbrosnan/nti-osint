"""
Fetches recent posts from public Telegram channels via the t.me/s/ web preview.
No account or API credentials required — public HTML only.

Add channel usernames (without @) to TELEGRAM_CHANNELS in config.py.

Limitations vs Telethon:
- Public channels only (no private/invite-only channels)
- Paginates up to 10 pages per channel (~200 posts); high-volume channels
  may not achieve full TELEGRAM_LOOKBACK_HOURS coverage
- 2s delay between page requests per channel; ~20s per high-volume channel
- HTML structure could change if Telegram updates their web frontend
"""
import re
import sqlite3
import time
from datetime import datetime, timezone, timedelta
from html import unescape

import requests

import config

_HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; NTI OSINT Pipeline/1.0)",
}
_PAGE_URL   = "https://t.me/s/{channel}"
_BEFORE_URL = "https://t.me/s/{channel}?before={msg_id}"
_MAX_PAGES  = 10


def fetch(conn: sqlite3.Connection) -> list[dict]:
    if not config.TELEGRAM_CHANNELS:
        return []

    cutoff   = datetime.now(timezone.utc) - timedelta(hours=config.TELEGRAM_LOOKBACK_HOURS)
    all_posts: list[dict] = []

    for channel in config.TELEGRAM_CHANNELS:
        try:
            posts = _fetch_channel(channel, cutoff)
            all_posts.extend(posts)
            print(f"    {channel}: {len(posts)} posts in window")
        except Exception as e:
            print(f"    {channel}: error — {e}")
        time.sleep(2)

    return all_posts


def _fetch_channel(channel: str, cutoff: datetime) -> list[dict]:
    posts: list[dict] = []
    url = _PAGE_URL.format(channel=channel)
    seen_ids: set[str] = set()

    for _ in range(_MAX_PAGES):
        resp = requests.get(url, headers=_HEADERS, timeout=15)
        if resp.status_code != 200:
            break

        page_posts = _parse_page(resp.text, channel)
        if not page_posts:
            break

        new_this_page = 0
        for p in page_posts:
            if p["msg_id"] not in seen_ids:
                seen_ids.add(p["msg_id"])
                if p["published"] >= cutoff:
                    posts.append(p)
                    new_this_page += 1

        # Stop if oldest post on this page predates the cutoff
        oldest_dt = min(p["published"] for p in page_posts)
        if oldest_dt < cutoff:
            break

        # Paginate backward
        oldest_id = min(int(p["msg_id"]) for p in page_posts)
        url = _BEFORE_URL.format(channel=channel, msg_id=oldest_id)
        time.sleep(2)

    return posts


def _parse_page(html: str, channel: str) -> list[dict]:
    posts: list[dict] = []

    for m in re.finditer(r'data-post="[^/]+/(\d+)"', html):
        msg_id      = m.group(1)
        block_start = m.start()

        next_m    = re.search(r'data-post=', html[block_start + len(m.group(0)):])
        block_end = (block_start + len(m.group(0)) + next_m.start()) if next_m else len(html)
        block     = html[block_start:block_end]

        # Datetime
        dt_m = re.search(r'datetime="([^"]+)"', block)
        if not dt_m:
            continue
        try:
            published = datetime.fromisoformat(dt_m.group(1))
            if published.tzinfo is None:
                published = published.replace(tzinfo=timezone.utc)
        except ValueError:
            continue

        # Message text — extract content between message_text div and message_footer
        text_m = re.search(
            r'tgme_widget_message_text[^"]*"[^>]*>(.*?)tgme_widget_message_footer',
            block, re.DOTALL,
        )
        if not text_m:
            continue

        raw  = text_m.group(1)
        text = re.sub(r'<[^>]+>', ' ', raw)        # strip HTML tags
        text = re.sub(r'\s+', ' ', text).strip()
        text = unescape(text)

        if len(text) < 20:
            continue

        posts.append({
            "channel":   channel,
            "msg_id":    msg_id,
            "published": published,
            "text":      text,
            "url":       f"https://t.me/{channel}/{msg_id}",
        })

    return posts
