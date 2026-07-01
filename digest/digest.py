"""
Queries pending alerts, formats a digest, delivers via Teams or email,
then marks delivered alerts as digest_sent = 1.
"""
import smtplib
import sqlite3
from datetime import datetime, timezone, timedelta
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import requests

import config
from digest import llm

# Friendly labels for event_type values used in digest headings
EVENT_TYPE_LABELS = {
    "earthquake":         "Seismic Events",
    "natural_hazard":     "Natural Hazards",
    "conflict_battle":    "Armed Conflict — Battles",
    "conflict_explosion": "Armed Conflict — Explosions",
    "conflict_other":     "Armed Conflict — Other",
    "news_nuclear":       "Nuclear News",
    "news_political":     "Political Events",
    "cyber_ics":          "ICS/SCADA Vulnerabilities",
    "cyber_general":      "Cyber Threats",
    "threat_advisory":    "DHS Threat Advisory",
}


# ---------------------------------------------------------------------------
# Query
# ---------------------------------------------------------------------------

def _fetch_pending(conn: sqlite3.Connection) -> list[dict]:
    cutoff = (
        datetime.now(timezone.utc) - timedelta(hours=config.DIGEST_LOOKBACK_HOURS)
    ).isoformat()

    rows = conn.execute(
        """
        SELECT
            a.alert_id,
            e.event_type,
            e.title,
            e.severity,
            e.severity_raw,
            e.location_name,
            e.event_time,
            e.url,
            e.relevance_score,
            s.site_name,
            s.country      AS site_country,
            s.site_type,
            a.distance_km
        FROM alerts a
        JOIN events e ON e.event_id = a.event_id
        JOIN sites  s ON s.site_id  = a.site_id
        WHERE a.digest_sent  = 0
          AND a.suppressed   = 0
          AND e.event_time  >= ?
        ORDER BY e.severity DESC, a.distance_km ASC
        """,
        (cutoff,),
    ).fetchall()

    cols = [
        "alert_id", "event_type", "title", "severity", "severity_raw",
        "location_name", "event_time", "url", "relevance_score",
        "site_name", "site_country", "site_type", "distance_km",
    ]
    return [dict(zip(cols, row)) for row in rows]


def _mark_sent(alert_ids: list[int], conn: sqlite3.Connection) -> None:
    conn.executemany(
        "UPDATE alerts SET digest_sent = 1 WHERE alert_id = ?",
        [(aid,) for aid in alert_ids],
    )
    conn.commit()


def _fetch_ntas(conn: sqlite3.Connection) -> list[dict]:
    """Return NTAS advisories newly ingested within the lookback window.
    Surfaces once on first ingest; repeat runs within the window are deduped by INSERT OR IGNORE."""
    cutoff = (
        datetime.now(timezone.utc) - timedelta(hours=config.DIGEST_LOOKBACK_HOURS)
    ).isoformat()
    rows = conn.execute(
        """
        SELECT title, severity, severity_raw, description, url, event_time
        FROM events
        WHERE source       = 'ntas'
          AND event_type   = 'threat_advisory'
          AND ingested_at >= ?
        ORDER BY severity DESC, event_time DESC
        """,
        (cutoff,),
    ).fetchall()
    cols = ["title", "severity", "severity_raw", "description", "url", "event_time"]
    return [dict(zip(cols, row)) for row in rows]


def _fetch_newsapi(conn: sqlite3.Connection) -> list[dict]:
    """Return newly ingested NewsAPI articles within the lookback window."""
    cutoff = (
        datetime.now(timezone.utc) - timedelta(hours=config.DIGEST_LOOKBACK_HOURS)
    ).isoformat()

    rows = conn.execute(
        """
        SELECT title, severity, tags, url, event_time
        FROM events
        WHERE source       = 'newsapi'
          AND ingested_at >= ?
          AND (relevance_score IS NULL OR relevance_score >= ?)
        ORDER BY severity DESC, event_time DESC
        """,
        (cutoff, config.MIN_RELEVANCE_SCORE),
    ).fetchall()

    cols = ["title", "severity", "tags", "url", "event_time"]
    return [dict(zip(cols, row)) for row in rows]


def _fetch_gdelt_news(conn: sqlite3.Connection) -> list[dict]:
    """Return newly ingested GDELT articles within the lookback window."""
    cutoff = (
        datetime.now(timezone.utc) - timedelta(hours=config.DIGEST_LOOKBACK_HOURS)
    ).isoformat()

    rows = conn.execute(
        """
        SELECT title, severity, tags, url, event_time, country
        FROM events
        WHERE source       = 'gdelt'
          AND ingested_at >= ?
          AND (relevance_score IS NULL OR relevance_score >= ?)
        ORDER BY severity DESC, event_time DESC
        """,
        (cutoff, config.MIN_RELEVANCE_SCORE),
    ).fetchall()

    cols = ["title", "severity", "tags", "url", "event_time", "country"]
    return [dict(zip(cols, row)) for row in rows]


def _fetch_telegram(conn: sqlite3.Connection) -> list[dict]:
    """Return newly ingested Telegram posts within the lookback window."""
    cutoff = (
        datetime.now(timezone.utc) - timedelta(hours=config.DIGEST_LOOKBACK_HOURS)
    ).isoformat()
    rows = conn.execute(
        """
        SELECT title, severity, tags, url, event_time
        FROM events
        WHERE source       = 'telegram'
          AND ingested_at >= ?
          AND (relevance_score IS NULL OR relevance_score >= ?)
        ORDER BY severity DESC, event_time DESC
        """,
        (cutoff, config.MIN_RELEVANCE_SCORE),
    ).fetchall()
    cols = ["title", "severity", "tags", "url", "event_time"]
    return [dict(zip(cols, row)) for row in rows]


def _fetch_nvd(conn: sqlite3.Connection) -> list[dict]:
    """Return recent NVD ICS CVEs not already surfaced via CISA KEV."""
    cutoff = (
        datetime.now(timezone.utc) - timedelta(hours=config.DIGEST_LOOKBACK_HOURS)
    ).isoformat()
    rows = conn.execute(
        """
        SELECT title, severity, severity_raw, tags, url, event_time
        FROM events
        WHERE source       = 'nvd'
          AND ingested_at >= ?
          AND source_id NOT IN (SELECT source_id FROM events WHERE source = 'cisa_kev')
        ORDER BY severity DESC, event_time DESC
        """,
        (cutoff,),
    ).fetchall()
    cols = ["title", "severity", "severity_raw", "tags", "url", "event_time"]
    return [dict(zip(cols, row)) for row in rows]


def _fetch_cast_risk(conn: sqlite3.Connection) -> list[dict]:
    """Return per-country CAST conflict risk for the most recent available period,
    with trend vs the prior 3 months and nuclear sites for LLM context."""
    try:
        rows = conn.execute(
            """
            WITH monthly_totals AS (
                SELECT
                    country, year, month_num, month_name,
                    year * 100 + month_num                AS period_key,
                    SUM(total_forecast)                   AS total_forecast,
                    SUM(battles_forecast)                 AS battles_forecast,
                    SUM(erv_forecast)                     AS erv_forecast,
                    SUM(vac_forecast)                     AS vac_forecast,
                    COUNT(DISTINCT admin1)                AS admin1_count
                FROM cast_forecasts
                WHERE country IN (SELECT DISTINCT country FROM sites)
                GROUP BY country, year, month_num, month_name
            ),
            ranked AS (
                SELECT *,
                       ROW_NUMBER() OVER (PARTITION BY country ORDER BY period_key DESC) AS rn
                FROM monthly_totals
            ),
            current_period AS (
                SELECT * FROM ranked WHERE rn = 1 AND total_forecast >= ?
            ),
            prior_avg AS (
                SELECT country, AVG(total_forecast) AS avg_prior
                FROM ranked
                WHERE rn BETWEEN 2 AND 4
                GROUP BY country
                HAVING COUNT(*) >= 2
            )
            SELECT
                c.country, c.year, c.month_name,
                c.total_forecast, c.battles_forecast, c.erv_forecast,
                c.vac_forecast, c.admin1_count, p.avg_prior
            FROM current_period c
            LEFT JOIN prior_avg p ON c.country = p.country
            ORDER BY c.total_forecast DESC
            LIMIT 10
            """,
            (config.ACLED_CAST_MIN_FORECAST,),
        ).fetchall()
    except Exception:
        return []  # table may not exist on older DBs

    cols = ["country", "year", "month_name", "total_forecast",
            "battles_forecast", "erv_forecast", "vac_forecast",
            "admin1_count", "avg_prior"]
    result = [dict(zip(cols, row)) for row in rows]

    # Enrich each row with nuclear site names for LLM context
    for c in result:
        sites = conn.execute(
            "SELECT site_name FROM sites WHERE country = ? AND operational = 1 ORDER BY site_name",
            (c["country"],)
        ).fetchall()
        c["sites"] = [s[0] for s in sites]

    return result


def _fetch_cisa_kev(conn: sqlite3.Connection) -> list[dict]:
    """Return newly ingested CISA KEV entries within the lookback window.
    Uses ingested_at as the 'seen' marker since KEV events don't go through alerts."""
    cutoff = (
        datetime.now(timezone.utc) - timedelta(hours=config.DIGEST_LOOKBACK_HOURS)
    ).isoformat()

    rows = conn.execute(
        """
        SELECT event_type, title, description, severity, tags, url, event_time
        FROM events
        WHERE source       = 'cisa_kev'
          AND ingested_at >= ?
          AND (relevance_score IS NULL OR relevance_score >= ?)
        ORDER BY severity DESC, event_time DESC
        """,
        (cutoff, config.MIN_RELEVANCE_SCORE),
    ).fetchall()

    cols = ["event_type", "title", "description", "severity", "tags", "url", "event_time"]
    return [dict(zip(cols, row)) for row in rows]


# ---------------------------------------------------------------------------
# Formatting
# ---------------------------------------------------------------------------

def _cast_dominant_type(c: dict) -> str:
    return max(
        [("battles", c["battles_forecast"]),
         ("explosions/remote violence", c["erv_forecast"]),
         ("civilian attacks", c["vac_forecast"])],
        key=lambda x: x[1],
    )[0]


def _cast_trend_str(c: dict) -> str:
    avg = c.get("avg_prior")
    if not avg or avg == 0:
        return ""
    pct = (c["total_forecast"] - avg) / avg * 100
    if pct > 15:
        return f" ↑{pct:.0f}%"
    elif pct < -15:
        return f" ↓{abs(pct):.0f}%"
    return " →"


def _format_cast_line(c: dict) -> str:
    """One-line summary for a CAST country risk entry."""
    return (
        f"{c['country']}: {c['total_forecast']:,} predicted events"
        f"{_cast_trend_str(c)} "
        f"(primarily {_cast_dominant_type(c)}, {c['admin1_count']} regions)"
    )


def _group_by_type(alerts: list[dict]) -> dict[str, list[dict]]:
    groups: dict[str, list[dict]] = {}
    for alert in alerts:
        groups.setdefault(alert["event_type"], []).append(alert)
    return groups


def _format_alert_line(a: dict) -> str:
    sev = a["severity_raw"] or f"{a['severity']:.1f}"
    dist = f"{a['distance_km']:.0f} km"
    return f"{a['title']} — {dist} from {a['site_name']} ({a['site_country']})"


def _build_text_body(
    alerts: list[dict],
    kev_entries: list[dict],
    news_articles: list[dict],
    newsapi_articles: list[dict],
    ntas_advisories: list[dict],
    nvd_entries: list[dict],
    run_time: str,
    summary: str | None = None,
    cast_risk: list[dict] | None = None,
) -> str:
    newsapi_articles = llm.cluster_articles(newsapi_articles)
    news_articles    = llm.cluster_articles(news_articles)

    has_content = alerts or kev_entries or news_articles or newsapi_articles or ntas_advisories or nvd_entries
    if not has_content:
        return f"NTI OSINT Digest — {run_time}\n\nNo alerts in the past {config.DIGEST_LOOKBACK_HOURS} hours."

    lines = [f"NTI OSINT Digest — {run_time}\n"]

    if summary:
        lines.append(f"AI Assessment: {summary}")
        lines.append("")

    if cast_risk:
        period = f"{cast_risk[0]['month_name']} {cast_risk[0]['year']}"
        lines.append(f"## Conflict Risk Context — CAST ({period})")
        for c in cast_risk[:5]:
            lines.append(f"  • {_format_cast_line(c)}")
        lines.append("")

    if ntas_advisories:
        lines.append(f"## ⚠ DHS NTAS Advisory ({len(ntas_advisories)})")
        for n in ntas_advisories:
            level = (n.get("severity_raw") or "Advisory").title()
            lines.append(f"  • [{level}] {n['title']}")
            if n.get("description"):
                lines.append(f"    {n['description'][:200]}")
            if n.get("url"):
                lines.append(f"    {n['url']}")
        lines.append("")

    if alerts:
        groups = _group_by_type(alerts)
        lines.append(f"{len(alerts)} proximity alert(s):")
        lines.append("")
        for event_type, group in groups.items():
            label = EVENT_TYPE_LABELS.get(event_type, event_type)
            lines.append(f"## {label} ({len(group)})")
            for a in group:
                lines.append(f"  • {_format_alert_line(a)}")
                if a.get("url"):
                    lines.append(f"    {a['url']}")
            lines.append("")

    if newsapi_articles:
        lines.append(f"## Nuclear Security — NewsAPI ({len(newsapi_articles)})")
        for n in newsapi_articles:
            count = n.get("cluster_count", 1)
            suffix = f" ({count} sources)" if count > 1 else ""
            lines.append(f"  • {n['title']}{suffix}")
            if n.get("url"):
                lines.append(f"    {n['url']}")
        lines.append("")

    if news_articles:
        lines.append(f"## Nuclear News — GDELT ({len(news_articles)})")
        for n in news_articles:
            count = n.get("cluster_count", 1)
            suffix = f" ({count} sources)" if count > 1 else ""
            lines.append(f"  • {n['title']}{suffix}")
            if n.get("url"):
                lines.append(f"    {n['url']}")
        lines.append("")

    if nvd_entries:
        lines.append(f"## New ICS CVEs — NVD ({len(nvd_entries)})")
        for v in nvd_entries:
            lines.append(f"  • [{v.get('severity_raw','?')} CVSS] {v['title']}")
            if v.get("url"):
                lines.append(f"    {v['url']}")
        lines.append("")

    if kev_entries:
        lines.append(f"## New CISA KEV Entries ({len(kev_entries)})")
        for k in kev_entries:
            ransomware = k.get("tags") and "ransomware:known" in k["tags"]
            flag = " ⚠ ransomware" if ransomware else ""
            lines.append(f"  • {k['title']}{flag}")
            if k.get("url"):
                lines.append(f"    {k['url']}")
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Teams delivery
# ---------------------------------------------------------------------------

def _build_adaptive_card(alerts: list[dict], kev_entries: list[dict], news_articles: list[dict], newsapi_articles: list[dict], ntas_advisories: list[dict], nvd_entries: list[dict], run_time: str, summary: str | None = None, telegram_posts: list[dict] | None = None, cast_risk: list[dict] | None = None) -> dict:
    """Build an Adaptive Card payload for the Power Automate webhook trigger."""
    newsapi_articles = llm.cluster_articles(newsapi_articles)
    news_articles    = llm.cluster_articles(news_articles)

    has_content = alerts or kev_entries or news_articles or newsapi_articles or ntas_advisories or nvd_entries
    if not has_content:
        body = [
            {"type": "TextBlock", "text": f"NTI OSINT Digest — {run_time}",
             "weight": "Bolder", "size": "Medium"},
            {"type": "TextBlock", "wrap": True,
             "text": f"No alerts in the past {config.DIGEST_LOOKBACK_HOURS} hours."},
        ]
    else:
        body = [
            {"type": "TextBlock", "text": f"NTI OSINT Digest — {run_time}",
             "weight": "Bolder", "size": "Medium"},
        ]

        if summary:
            body.append({"type": "TextBlock", "wrap": True, "spacing": "Medium",
                         "isSubtle": True, "text": summary})

        if ntas_advisories:
            body.append({"type": "TextBlock", "wrap": True, "spacing": "Medium",
                         "weight": "Bolder", "color": "Attention",
                         "text": f"⚠ DHS NTAS Advisory ({len(ntas_advisories)})"})
            for n in ntas_advisories:
                level = (n.get("severity_raw") or "Advisory").title()
                line  = f"[{level}] {n['title']}"
                text  = f"[{line}]({n['url']})" if n.get("url") else line
                body.append({"type": "TextBlock", "wrap": True, "spacing": "None",
                             "text": f"• {text}"})
                if n.get("description"):
                    body.append({"type": "TextBlock", "wrap": True, "spacing": "None",
                                 "isSubtle": True, "text": n["description"][:200]})

        if alerts:
            # Count by event type for compact summary line
            type_counts: dict[str, int] = {}
            for a in alerts:
                lbl = EVENT_TYPE_LABELS.get(a["event_type"], a["event_type"])
                type_counts[lbl] = type_counts.get(lbl, 0) + 1
            count_line = "  |  ".join(f"{lbl}: {n}" for lbl, n in type_counts.items())
            body.append({"type": "TextBlock", "wrap": True, "spacing": "Medium",
                         "weight": "Bolder",
                         "text": f"Proximity Alerts ({len(alerts)} total)"})
            body.append({"type": "TextBlock", "wrap": True, "spacing": "None",
                         "isSubtle": True, "text": count_line})
            # Top 3 by severity — fetch order is already severity DESC, distance_km ASC
            body.append({"type": "TextBlock", "wrap": True, "spacing": "Small",
                         "text": "Top alerts:"})
            for a in alerts[:3]:
                line = _format_alert_line(a)
                text = f"[{line}]({a['url']})" if a.get("url") else line
                body.append({"type": "TextBlock", "wrap": True, "spacing": "None",
                             "text": f"• {text}"})

        if cast_risk:
            period = f"{cast_risk[0]['month_name']} {cast_risk[0]['year']}"
            body.append({"type": "TextBlock", "wrap": True, "spacing": "Medium",
                         "weight": "Bolder",
                         "text": f"Conflict Risk Context — CAST ({period})"})
            for c in cast_risk[:5]:
                body.append({"type": "TextBlock", "wrap": True, "spacing": "None",
                             "text": f"• {_format_cast_line(c)}"})

        if newsapi_articles:
            body.append({"type": "TextBlock", "wrap": True, "spacing": "Medium",
                         "text": f"**Nuclear Security — NewsAPI** ({len(newsapi_articles)})"})
            for n in newsapi_articles:
                count  = n.get("cluster_count", 1)
                suffix = f" ({count} sources)" if count > 1 else ""
                label  = f"{n['title']}{suffix}"
                text   = f"[{label}]({n['url']})" if n.get("url") else label
                body.append({"type": "TextBlock", "wrap": True, "spacing": "None",
                             "text": f"• {text}"})

        if news_articles:
            _MAX_GDELT = 15
            body.append({"type": "TextBlock", "wrap": True, "spacing": "Medium",
                         "text": f"**Nuclear News — GDELT** ({len(news_articles)})"})
            for n in news_articles[:_MAX_GDELT]:
                count  = n.get("cluster_count", 1)
                suffix = f" ({count} sources)" if count > 1 else ""
                label  = f"{n['title']}{suffix}"
                text   = f"[{label}]({n['url']})" if n.get("url") else label
                body.append({"type": "TextBlock", "wrap": True, "spacing": "None",
                             "text": f"• {text}"})
            if len(news_articles) > _MAX_GDELT:
                body.append({"type": "TextBlock", "wrap": True, "spacing": "None",
                             "isSubtle": True,
                             "text": f"  ... {len(news_articles) - _MAX_GDELT} more"})

        if nvd_entries:
            body.append({"type": "TextBlock", "wrap": True, "spacing": "Medium",
                         "text": f"**New ICS CVEs — NVD** ({len(nvd_entries)})"})
            for v in nvd_entries:
                line = f"[{v.get('severity_raw','?')} CVSS] {v['title']}"
                text = f"[{line}]({v['url']})" if v.get("url") else line
                body.append({"type": "TextBlock", "wrap": True, "spacing": "None",
                             "text": f"• {text}"})

        if telegram_posts:
            _MAX_TELEGRAM = 10
            body.append({"type": "TextBlock", "wrap": True, "spacing": "Medium",
                         "text": f"**Telegram Intel** ({len(telegram_posts)})"})
            for p in telegram_posts[:_MAX_TELEGRAM]:
                channel = (p.get("tags") or "").split("|")[-1]
                label   = f"[@{channel}] {p['title']}" if channel else p["title"]
                text    = f"[{label}]({p['url']})" if p.get("url") else label
                body.append({"type": "TextBlock", "wrap": True, "spacing": "None",
                             "text": f"• {text}"})
            if len(telegram_posts) > _MAX_TELEGRAM:
                body.append({"type": "TextBlock", "wrap": True, "spacing": "None",
                             "isSubtle": True,
                             "text": f"  ... {len(telegram_posts) - _MAX_TELEGRAM} more"})

        if kev_entries:
            body.append({"type": "TextBlock", "wrap": True, "spacing": "Medium",
                         "text": f"**New CISA KEV Entries** ({len(kev_entries)})"})
            for k in kev_entries:
                ransomware = k.get("tags") and "ransomware:known" in k["tags"]
                flag = " ⚠ ransomware" if ransomware else ""
                line = f"{k['title']}{flag}"
                text = f"[{line}]({k['url']})" if k.get("url") else line
                body.append({"type": "TextBlock", "wrap": True, "spacing": "None",
                             "text": f"• {text}"})

    return {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "body": body,
            },
        }],
    }


def _send_teams(alerts: list[dict], kev_entries: list[dict], news_articles: list[dict], newsapi_articles: list[dict], ntas_advisories: list[dict], nvd_entries: list[dict], run_time: str, summary: str | None = None, telegram_posts: list[dict] | None = None, cast_risk: list[dict] | None = None) -> None:
    import json as _json
    payload = _build_adaptive_card(alerts, kev_entries, news_articles, newsapi_articles, ntas_advisories, nvd_entries, run_time, summary, telegram_posts, cast_risk)
    payload_bytes = _json.dumps(payload).encode()
    print(f"  Teams: sending {len(payload_bytes):,} byte payload ({len(payload['attachments'][0]['content']['body'])} card elements)")
    response = requests.post(config.TEAMS_WEBHOOK_URL, json=payload, timeout=15)
    print(f"  Teams: HTTP {response.status_code} — {response.text[:300]!r}")
    response.raise_for_status()


# ---------------------------------------------------------------------------
# Email delivery
# ---------------------------------------------------------------------------

def _send_email(alerts: list[dict], kev_entries: list[dict], news_articles: list[dict], newsapi_articles: list[dict], ntas_advisories: list[dict], nvd_entries: list[dict], run_time: str, summary: str | None = None, cast_risk: list[dict] | None = None) -> None:
    total = len(alerts) + len(kev_entries) + len(news_articles) + len(newsapi_articles) + len(ntas_advisories) + len(nvd_entries)
    subject = f"NTI OSINT Digest — {run_time} ({total} items)"
    body = _build_text_body(alerts, kev_entries, news_articles, newsapi_articles, ntas_advisories, nvd_entries, run_time, summary, cast_risk)

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"]    = config.SMTP_USER
    msg["To"]      = ", ".join(config.DIGEST_RECIPIENTS)
    msg.attach(MIMEText(body, "plain"))

    with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT) as server:
        server.starttls()
        server.login(config.SMTP_USER, config.SMTP_PASSWORD)
        server.sendmail(config.SMTP_USER, config.DIGEST_RECIPIENTS, msg.as_string())


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

def run(conn: sqlite3.Connection) -> int:
    """Fetch pending alerts and new feed entries, deliver digest, mark sent."""
    alerts           = _fetch_pending(conn)
    kev_entries      = _fetch_cisa_kev(conn)
    news_articles    = _fetch_gdelt_news(conn)
    newsapi_articles = _fetch_newsapi(conn)
    ntas_advisories  = _fetch_ntas(conn)
    nvd_entries      = _fetch_nvd(conn)
    telegram_posts   = _fetch_telegram(conn)
    cast_risk        = _fetch_cast_risk(conn)
    run_time         = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    print(
        f"  Digest: {len(ntas_advisories)} NTAS advisory(s), "
        f"{len(alerts)} proximity alert(s), "
        f"{len(newsapi_articles)} NewsAPI articles, "
        f"{len(news_articles)} GDELT articles, "
        f"{len(telegram_posts)} Telegram posts, "
        f"{len(nvd_entries)} new NVD ICS CVEs, "
        f"{len(kev_entries)} new KEV entries, "
        f"{len(cast_risk)} CAST risk countries"
    )

    summary: str | None = None
    if llm.is_available():
        print("  LLM: generating threat assessment...")
        summary = llm.threat_assessment(
            alerts, newsapi_articles, news_articles, ntas_advisories, nvd_entries,
            cast_risk=cast_risk,
        )
        print(f"  LLM: {'ok' if summary else 'no output'}")
    else:
        print("  LLM: Ollama not available -- skipping threat assessment")

    if config.DIGEST_MODE == "teams":
        _send_teams(alerts, kev_entries, news_articles, newsapi_articles, ntas_advisories, nvd_entries, run_time, summary, telegram_posts, cast_risk)
    elif config.DIGEST_MODE == "email":
        _send_email(alerts, kev_entries, news_articles, newsapi_articles, ntas_advisories, nvd_entries, run_time, summary, cast_risk)
    else:
        raise ValueError(f"Unknown DIGEST_MODE: {config.DIGEST_MODE!r} -- expected 'teams' or 'email'")

    if alerts:
        _mark_sent([a["alert_id"] for a in alerts], conn)

    return len(alerts) + len(kev_entries) + len(news_articles) + len(newsapi_articles) + len(ntas_advisories) + len(nvd_entries)
