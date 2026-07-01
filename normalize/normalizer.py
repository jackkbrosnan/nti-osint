"""
Maps raw feed data to the unified events schema and inserts into the DB.
One normalize_<source> function per feed; all funnel into insert_events().
"""
import json
import math
import re
import sqlite3
from datetime import datetime, timezone
from urllib.parse import urlparse


def normalize_usgs(feature: dict) -> dict | None:
    props = feature.get("properties", {})
    coords = (feature.get("geometry") or {}).get("coordinates", [])

    mag = props.get("mag")
    if mag is None:
        return None

    lon = coords[0] if len(coords) > 0 else None
    lat = coords[1] if len(coords) > 1 else None

    time_ms = props.get("time")
    if time_ms:
        event_time = datetime.fromtimestamp(time_ms / 1000, tz=timezone.utc).isoformat()
    else:
        return None

    place = props.get("place") or ""

    return {
        "source":         "usgs",
        "source_id":      feature.get("id"),
        "event_type":     "earthquake",
        "title":          f"M{mag} - {place}",
        "description":    place,
        "severity":       min(float(mag), 10.0),
        "severity_raw":   str(mag),
        "lat":            lat,
        "lon":            lon,
        "country":        None,
        "location_name":  place,
        "event_time":     event_time,
        "tags":           None,
        "url":            props.get("url"),
        "raw_json":       json.dumps(feature),
    }


_ACLED_TYPE_MAP = {
    "Battles":                      "conflict_battle",
    "Explosions/Remote violence":   "conflict_explosion",
    "Violence against civilians":   "conflict_other",
    "Strategic developments":       "conflict_other",
}


def normalize_acled(record: dict) -> dict | None:
    event_date = record.get("event_date", "")
    if not event_date:
        return None

    try:
        lat = float(record["latitude"])  if record.get("latitude")  else None
        lon = float(record["longitude"]) if record.get("longitude") else None
    except (ValueError, TypeError):
        lat = lon = None

    try:
        fatalities = int(record.get("fatalities") or 0)
    except (ValueError, TypeError):
        fatalities = 0

    severity = min(math.log10(fatalities + 1) * 3, 10.0)

    event_type_raw = record.get("event_type", "")
    event_type     = _ACLED_TYPE_MAP.get(event_type_raw, "conflict_other")
    sub_event_type = record.get("sub_event_type") or ""

    location = record.get("location") or ""
    country  = record.get("country")  or ""
    location_name = f"{location}, {country}" if location and country else location or country

    title = " — ".join(p for p in [event_type_raw, sub_event_type, location_name] if p)
    tags  = f"{sub_event_type}|fatalities:{fatalities}" if sub_event_type else f"fatalities:{fatalities}"

    return {
        "source":        "acled",
        "source_id":     str(record.get("event_id_cnty", "")),
        "event_type":    event_type,
        "title":         title,
        "description":   record.get("notes") or "",
        "severity":      round(severity, 2),
        "severity_raw":  str(fatalities),
        "lat":           lat,
        "lon":           lon,
        "country":       country,
        "location_name": location_name,
        "event_time":    f"{event_date}T00:00:00+00:00",
        "tags":          tags,
        "url":           None,
        "raw_json":      json.dumps(record),
    }


# Terms used to classify a KEV entry as cyber_ics vs cyber_general.
# Checked against vendorProject + product (case-insensitive).
_ICS_TERMS = {
    "scada", "ics", "industrial", "plc", "hmi", "dcs", "rtu",
    "historian", "modbus", "dnp3", "opc", "fieldbus", "distributed control",
    "simatic", "wincc", "wonderware", "factorytalk", "clearscada",
    "ignition", "citect", "intouch", "ge digital", "schneider electric",
    "rockwell", "honeywell", "emerson", "yokogawa", "abb",
}


def normalize_nvd(vuln: dict) -> dict | None:
    cve    = vuln.get("cve", {})
    cve_id = cve.get("id", "").strip()
    if not cve_id:
        return None

    # English description
    desc = next(
        (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
        "",
    ).strip()

    # CVSS score: prefer v3.1, then v3.0, then v2
    score, severity_str = None, ""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        ms = cve.get("metrics", {}).get(key, [])
        m  = next((x for x in ms if x.get("type") == "Primary"), None) or (ms[0] if ms else None)
        if m:
            score        = m["cvssData"]["baseScore"]
            severity_str = m["cvssData"].get("baseSeverity", "")
            break

    if score is None or score < 7.0:
        return None

    # Only ICS/SCADA relevant CVEs — checked against description text
    if not any(term in desc.lower() for term in _ICS_TERMS):
        return None

    published = cve.get("published", "")
    try:
        # NVD timestamps: "2026-06-10T15:16:30.540" — treat as UTC
        event_time = datetime.fromisoformat(published).replace(tzinfo=timezone.utc).isoformat()
    except (ValueError, TypeError):
        return None

    refs  = cve.get("references", [])
    url   = f"https://nvd.nist.gov/vuln/detail/{cve_id}"

    return {
        "source":        "nvd",
        "source_id":     cve_id,
        "event_type":    "cyber_ics",
        "title":         f"{cve_id} — {desc[:120]}",
        "description":   desc,
        "severity":      round(score, 1),
        "severity_raw":  str(score),
        "lat":           None,
        "lon":           None,
        "country":       None,
        "location_name": None,
        "event_time":    event_time,
        "tags":          severity_str.lower() or None,
        "url":           url,
        "raw_json":      None,
    }


def normalize_cisa_kev(vuln: dict) -> dict | None:
    cve_id   = vuln.get("cveID", "")
    date_str = vuln.get("dateAdded", "")
    if not cve_id or not date_str:
        return None

    vendor  = vuln.get("vendorProject", "") or ""
    product = vuln.get("product", "")       or ""
    name    = vuln.get("vulnerabilityName", "") or ""
    desc    = vuln.get("shortDescription", "")  or ""
    ransomware = (vuln.get("knownRansomwareCampaignUse") or "").lower() == "known"

    combined = f"{vendor} {product}".lower()
    is_ics   = any(term in combined for term in _ICS_TERMS)
    event_type = "cyber_ics" if is_ics else "cyber_general"

    # KEV doesn't carry CVSS scores; use 9.0 for ransomware-associated, 8.0 otherwise
    severity = 9.0 if ransomware else 8.0

    tags_parts = [p for p in [vendor, product] if p]
    if ransomware:
        tags_parts.append("ransomware:known")
    tags = "|".join(tags_parts) if tags_parts else None

    return {
        "source":        "cisa_kev",
        "source_id":     cve_id,
        "event_type":    event_type,
        "title":         name or f"{vendor} {product} — {cve_id}",
        "description":   desc,
        "severity":      severity,
        "severity_raw":  "9.0" if ransomware else "8.0",
        "lat":           None,
        "lon":           None,
        "country":       None,
        "location_name": None,
        "event_time":    f"{date_str}T00:00:00+00:00",
        "tags":          tags,
        "url":           f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "raw_json":      json.dumps(vuln),
    }


_RE_PURE_NUM    = re.compile(r'^\d+$')
_RE_DATE_SEG    = re.compile(r'^\d{4}-\d{2}-\d{2}$')
_RE_DATE_SUFFIX = re.compile(r'-\d{4}-\d{2}-\d{2}$')
_RE_HEX_SUFFIX  = re.compile(r'[-_][a-f0-9]{8,}$', re.IGNORECASE)
_RE_NUM_SUFFIX  = re.compile(r'[-_]\d{6,}$')
_RE_EXT         = re.compile(r'\.(html?|php|aspx?)$', re.IGNORECASE)
_RE_HAS_ALPHA   = re.compile(r'[a-zA-Z]')


def _slug_to_title(url: str, fallback: str) -> str:
    """Derive a readable headline from a SEO-friendly news URL slug.

    Walks path segments from the end, skips pure numbers and date segments,
    then strips trailing dates/IDs and converts hyphens to title-cased words.
    Falls back to the outlet name when no usable slug is found.
    """
    try:
        segments = [s for s in urlparse(url).path.split("/") if s]
        for seg in reversed(segments):
            if _RE_PURE_NUM.match(seg) or _RE_DATE_SEG.match(seg):
                continue
            slug = _RE_EXT.sub("", seg)
            slug = _RE_DATE_SUFFIX.sub("", slug)
            slug = _RE_HEX_SUFFIX.sub("", slug)
            slug = _RE_NUM_SUFFIX.sub("", slug)
            slug = re.sub(r"[-_]+", " ", slug).strip()
            words = slug.split()
            if len(words) >= 2 and any(len(w) >= 4 for w in words) and _RE_HAS_ALPHA.search(slug):
                return slug.title()
    except Exception:
        pass
    return fallback


# Keywords that raise the severity of a news article above the baseline.
# Baseline is 3.0; incident-level keywords push it to 5.0 or 7.0.
_NEWS_INCIDENT_TERMS   = {"explosion", "attack", "fire", "incident", "emergency", "crisis", "strike", "blast"}
_NEWS_CRITICAL_TERMS   = {"meltdown", "radiation", "leak", "fallout", "disaster", "criticality", "rupture"}


def normalize_gdelt(article: dict) -> dict | None:
    url   = article.get("url", "").strip()
    title = (article.get("title") or "").strip()
    if not url:
        return None

    seen = article.get("seendate", "")
    try:
        event_time = datetime.strptime(seen, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc).isoformat()
    except (ValueError, TypeError):
        return None

    domain        = article.get("domain")        or ""
    language      = article.get("language")      or ""
    sourcecountry = article.get("sourcecountry") or ""

    # GKG articles have no title — derive one from the URL slug, fall back to outlet name
    if not title or title == domain:
        title = _slug_to_title(url, fallback=domain)

    title_lower = title.lower()
    if any(t in title_lower for t in _NEWS_CRITICAL_TERMS):
        severity = 7.0
    elif any(t in title_lower for t in _NEWS_INCIDENT_TERMS):
        severity = 5.0
    else:
        severity = 3.0

    tags_parts = [p for p in [domain, language, sourcecountry] if p]

    return {
        "source":        "gdelt",
        "source_id":     url,
        "event_type":    "news_nuclear",
        "title":         title,
        "description":   None,
        "severity":      severity,
        "severity_raw":  str(severity),
        "lat":           None,
        "lon":           None,
        "country":       sourcecountry or None,
        "location_name": None,
        "event_time":    event_time,
        "tags":          "|".join(tags_parts) or None,
        "url":           url,
        "raw_json":      None,  # articles are just metadata; raw URL is sufficient
    }


_NTAS_TYPE_SEVERITY = {
    "bulletin":        7.0,
    "elevated":        8.5,
    "elevated threat": 8.5,
    "imminent":        10.0,
    "imminent threat": 10.0,
}


def normalize_ntas(alert: dict) -> dict | None:
    headline = alert.get("headline", "").strip()
    issued   = alert.get("issued", "").strip()
    if not headline or not issued:
        return None

    try:
        event_time = datetime.fromisoformat(issued).astimezone(timezone.utc).isoformat()
    except (ValueError, TypeError):
        return None

    alert_type = alert.get("alert_type", "").strip()
    severity   = _NTAS_TYPE_SEVERITY.get(alert_type.lower(), 7.0)

    source_id = alert.get("id", "").strip() or headline[:80]

    return {
        "source":        "ntas",
        "source_id":     source_id,
        "event_type":    "threat_advisory",
        "title":         headline,
        "description":   alert.get("summary", "").strip() or None,
        "severity":      severity,
        "severity_raw":  alert_type,
        "lat":           None,
        "lon":           None,
        "country":       "US",
        "location_name": None,
        "event_time":    event_time,
        "tags":          alert_type.lower() or None,
        "url":           alert.get("url", "").strip() or None,
        "raw_json":      None,
    }


_GDELT_EVENT_TYPE_MAP = {
    "14": "conflict_other",    # Protest
    "15": "conflict_other",    # Exhibit Force Posture
    "16": "conflict_other",    # Reduce Relations
    "17": "conflict_other",    # Coerce
    "18": "conflict_battle",   # Assault
    "19": "conflict_battle",   # Fight
    "20": "conflict_explosion",# Use Unconventional Mass Violence
}


def normalize_gdelt_events(row: dict) -> dict | None:
    event_id = row.get("event_id", "").strip()
    if not event_id:
        return None

    try:
        lat = float(row["lat"])
        lon = float(row["lon"])
    except (ValueError, TypeError, KeyError):
        return None

    date_added = row.get("date_added", "")
    try:
        event_time = datetime.strptime(date_added, "%Y%m%d%H%M%S") \
                              .replace(tzinfo=timezone.utc).isoformat()
    except (ValueError, TypeError):
        return None

    try:
        goldstein = float(row.get("goldstein", 0))
    except (ValueError, TypeError):
        goldstein = 0.0
    severity = min(-goldstein, 10.0)

    event_root = row.get("event_root", "")
    event_type = _GDELT_EVENT_TYPE_MAP.get(event_root, "conflict_other")

    actor1   = (row.get("actor1") or "").strip() or "Unknown"
    actor2   = (row.get("actor2") or "").strip() or "Unknown"
    location = (row.get("location") or "").strip()
    country  = (row.get("country") or "").strip() or None

    title = f"{actor1} vs {actor2}"
    if location:
        title = f"{title} — {location}"

    event_code = row.get("event_code", "")
    quad_class = row.get("quad_class", "")
    tags = "|".join(p for p in [event_code, f"Q{quad_class}", country] if p)

    return {
        "source":        "gdelt_events",
        "source_id":     event_id,
        "event_type":    event_type,
        "title":         title,
        "description":   None,
        "severity":      round(severity, 2),
        "severity_raw":  row.get("goldstein", ""),
        "lat":           round(lat, 5),
        "lon":           round(lon, 5),
        "country":       country,
        "location_name": location or None,
        "event_time":    event_time,
        "tags":          tags or None,
        "url":           row.get("url") or None,
        "raw_json":      None,
    }


# NWS severity string → normalized 0.0-10.0 scale.
# Nuclear-specific event types get a floor boost regardless of NWS severity.
_NOAA_SEVERITY_MAP = {
    "Extreme": 8.0,
    "Severe":  6.0,
    "Moderate": 4.0,
    "Minor":   2.0,
}
_NOAA_NUCLEAR_EVENTS = {"Nuclear Power Plant Warning", "Radiological Hazard Warning"}
_NOAA_HIGH_IMPACT    = {"Tsunami Warning", "Hurricane Warning", "Evacuation Immediate",
                        "Shelter-In-Place Warning"}


def normalize_noaa(feature: dict) -> dict | None:
    props    = feature.get("properties", {})
    alert_id = props.get("id", "").strip()
    if not alert_id:
        return None

    event        = props.get("event", "")
    severity_str = props.get("severity", "")
    severity     = _NOAA_SEVERITY_MAP.get(severity_str, 4.0)

    if event in _NOAA_NUCLEAR_EVENTS:
        severity = max(severity, 9.0)
    elif event in _NOAA_HIGH_IMPACT:
        severity = max(severity, 7.0)

    onset = props.get("onset") or props.get("sent") or ""
    try:
        from datetime import timezone as _tz
        event_time = datetime.fromisoformat(onset).astimezone(_tz.utc).isoformat()
    except (ValueError, TypeError):
        return None

    # Compute centroid from polygon geometry when available.
    # Many NWS alerts use county codes instead of polygons — those get null coords
    # and skip the geofence step.
    lat = lon = None
    geometry = feature.get("geometry")
    if geometry:
        gtype = geometry.get("type")
        if gtype == "Polygon":
            coords = geometry["coordinates"][0]
            lon = sum(c[0] for c in coords) / len(coords)
            lat = sum(c[1] for c in coords) / len(coords)
        elif gtype == "MultiPolygon":
            all_coords = [c for ring in geometry["coordinates"] for c in ring[0]]
            lon = sum(c[0] for c in all_coords) / len(all_coords)
            lat = sum(c[1] for c in all_coords) / len(all_coords)

    area_desc   = (props.get("areaDesc") or "").strip()
    headline    = (props.get("headline") or f"{event} — {area_desc}").strip()
    description = (props.get("description") or "").strip() or None

    return {
        "source":        "noaa",
        "source_id":     alert_id,
        "event_type":    "natural_hazard",
        "title":         headline[:500],
        "description":   description,
        "severity":      severity,
        "severity_raw":  severity_str,
        "lat":           round(lat, 5) if lat is not None else None,
        "lon":           round(lon, 5) if lon is not None else None,
        "country":       "US",
        "location_name": area_desc[:200] or None,
        "event_time":    event_time,
        "tags":          event,
        "url":           props.get("@id"),
        "raw_json":      None,
    }


# NewsAPI severity thresholds — higher baseline than GDELT because
# queries are already targeted; these keywords indicate escalating concern.
_NEWSAPI_CRITICAL_TERMS  = {"smuggle", "smuggling", "trafficking", "stolen", "theft",
                             "dirty bomb", "radiological weapon", "nuclear device",
                             "meltdown", "criticality", "fallout", "detonation"}
_NEWSAPI_INCIDENT_TERMS  = {"attack", "explosion", "blast", "breach", "arrest",
                             "seized", "interdicted", "threat", "plot", "incident",
                             "emergency", "evacuation", "crisis"}


def normalize_newsapi(article: dict) -> dict | None:
    url   = (article.get("url") or "").strip()
    title = (article.get("title") or "").strip()
    if not url or not title or title == "[Removed]":
        return None

    published = article.get("publishedAt") or ""
    try:
        event_time = datetime.strptime(published, "%Y-%m-%dT%H:%M:%SZ") \
                              .replace(tzinfo=timezone.utc).isoformat()
    except (ValueError, TypeError):
        return None

    description = (article.get("description") or "").strip() or None
    source_name = (article.get("source") or {}).get("name") or ""
    query_name  = article.get("_query_name") or ""
    event_type  = article.get("_event_type") or "news_nuclear"

    combined = f"{title} {description or ''}".lower()
    if any(t in combined for t in _NEWSAPI_CRITICAL_TERMS):
        severity = 8.0
    elif any(t in combined for t in _NEWSAPI_INCIDENT_TERMS):
        severity = 6.0
    else:
        severity = 4.0

    tags_parts = [p for p in [source_name, query_name] if p]

    return {
        "source":        "newsapi",
        "source_id":     url,
        "event_type":    event_type,
        "title":         title,
        "description":   description,
        "severity":      severity,
        "severity_raw":  str(severity),
        "lat":           None,
        "lon":           None,
        "country":       None,
        "location_name": None,
        "event_time":    event_time,
        "tags":          "|".join(tags_parts) or None,
        "url":           url,
        "raw_json":      None,
    }


def normalize_telegram(post: dict) -> dict | None:
    text    = (post.get("text") or "").strip()
    channel = (post.get("channel") or "").strip()
    msg_id  = (post.get("msg_id") or "").strip()
    url     = (post.get("url") or "").strip()

    if not text or not channel or not msg_id:
        return None

    published = post.get("published")
    if not published:
        return None
    try:
        event_time = published.isoformat() if hasattr(published, "isoformat") else str(published)
    except Exception:
        return None

    # Use first sentence as title (up to 150 chars)
    title = text[:150]
    dot = title.find(". ")
    if dot > 30:
        title = title[:dot + 1]

    combined = text.lower()
    if any(t in combined for t in _NEWSAPI_CRITICAL_TERMS):
        severity = 8.0
    elif any(t in combined for t in _NEWSAPI_INCIDENT_TERMS):
        severity = 6.0
    else:
        severity = 3.0

    return {
        "source":        "telegram",
        "source_id":     f"{channel}/{msg_id}",
        "event_type":    "news_nuclear",
        "title":         title,
        "description":   text,
        "severity":      severity,
        "severity_raw":  str(severity),
        "lat":           None,
        "lon":           None,
        "country":       None,
        "location_name": f"@{channel}",
        "event_time":    event_time,
        "tags":          f"telegram|{channel}",
        "url":           url or None,
        "raw_json":      None,
    }


# ---------------------------------------------------------------------------
# Relevance scoring
# ---------------------------------------------------------------------------

def _load_keywords(conn: sqlite3.Connection) -> list[tuple]:
    return conn.execute(
        "SELECT term, weight, source FROM keywords WHERE active = 1"
    ).fetchall()


def _score_relevance(event: dict, keywords: list[tuple]) -> float:
    text = " ".join(filter(None, [
        event.get("title") or "",
        event.get("description") or "",
        event.get("tags") or "",
    ])).lower()

    source = event.get("source", "")
    total = 0.0
    for term, weight, kw_source in keywords:
        if kw_source and kw_source != source:
            continue
        if term.lower() in text:
            total += weight

    # 10.0 cumulative weight = score of 1.0; cap there
    return min(total / 10.0, 1.0)


# ---------------------------------------------------------------------------
# DB insertion
# ---------------------------------------------------------------------------

def insert_events(events: list[dict | None], conn: sqlite3.Connection) -> int:
    """Insert normalized events, skipping duplicates. Returns count of new rows."""
    keywords = _load_keywords(conn)
    inserted = 0

    for event in events:
        if event is None:
            continue

        event["relevance_score"] = _score_relevance(event, keywords)

        conn.execute(
            """
            INSERT OR IGNORE INTO events
                (source, source_id, event_type, title, description,
                 severity, severity_raw, lat, lon, country, location_name,
                 event_time, tags, relevance_score, url, raw_json)
            VALUES
                (:source, :source_id, :event_type, :title, :description,
                 :severity, :severity_raw, :lat, :lon, :country, :location_name,
                 :event_time, :tags, :relevance_score, :url, :raw_json)
            """,
            event,
        )
        if conn.execute("SELECT changes()").fetchone()[0]:
            inserted += 1

    conn.commit()
    return inserted
