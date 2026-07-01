"""
Optional LLM layer using a locally-running Ollama instance.

Provides two capabilities:
  1. cluster_articles() — deterministic word-overlap deduplication of
     syndicated news. Groups articles covering the same story into one
     representative entry. No LLM required; always available.

  2. threat_assessment() — LLM-generated 2-3 sentence analytical summary
     of the day's most significant items. Requires Ollama to be running.
     Returns None gracefully if unavailable.

Install Ollama:  https://ollama.com
Pull model:      ollama pull mistral-nemo
"""
import re
import json
import sqlite3

import requests

import config

_TAGS_URL = f"{config.OLLAMA_URL}/api/tags"
_CHAT_URL = f"{config.OLLAMA_URL}/api/chat"

_STOPWORDS = {
    "a", "an", "the", "and", "or", "but", "in", "on", "at", "to", "for",
    "of", "with", "by", "from", "as", "is", "was", "are", "were", "be",
    "been", "have", "has", "had", "will", "would", "could", "should",
    "that", "this", "its", "not", "also", "after", "amid", "over",
    "into", "out", "up", "more", "than", "about", "says", "said",
}


# ---------------------------------------------------------------------------
# Availability check
# ---------------------------------------------------------------------------

def is_available() -> bool:
    """Return True if Ollama is running and the configured model is present."""
    if not config.OLLAMA_ENABLED:
        return False
    try:
        resp = requests.get(_TAGS_URL, timeout=3)
        if resp.status_code != 200:
            return False
        models = [m["name"] for m in resp.json().get("models", [])]
        target = config.OLLAMA_MODEL.split(":")[0]
        return any(m.startswith(target) for m in models)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Article clustering (no LLM)
# ---------------------------------------------------------------------------

def _words(title: str) -> set[str]:
    tokens = re.sub(r"[^a-z0-9\s]", "", title.lower()).split()
    return {t for t in tokens if len(t) >= 4 and t not in _STOPWORDS}


def cluster_articles(articles: list[dict], threshold: float = 0.35) -> list[dict]:
    """
    Group syndicated near-duplicate articles by title word overlap (Jaccard).

    Returns one representative article per story cluster. The representative
    is the first article in the group (assumed highest-severity since callers
    pass articles sorted by severity DESC). Two extra keys are added:
      cluster_count   — total number of articles in this cluster
      cluster_sources — list of distinct outlet names in the cluster
    """
    if len(articles) <= 2:
        for a in articles:
            a.setdefault("cluster_count", 1)
            a.setdefault("cluster_sources", [])
        return articles

    clusters: list[tuple[set[str], list[dict]]] = []

    for article in articles:
        words = _words(article.get("title") or "")

        best_j, best_i = 0.0, -1
        for i, (cw, _) in enumerate(clusters):
            if not cw or not words:
                continue
            j = len(words & cw) / len(words | cw)
            if j > best_j:
                best_j, best_i = j, i

        if best_j >= threshold:
            existing_words, group = clusters[best_i]
            clusters[best_i] = (existing_words | words, group + [article])
        else:
            clusters.append((words, [article]))

    result = []
    for _, group in clusters:
        rep = dict(group[0])
        rep["cluster_count"] = len(group)
        seen_sources: list[str] = []
        for a in group:
            src = (a.get("tags") or "").split("|")[0].strip()
            if src and src not in seen_sources:
                seen_sources.append(src)
        rep["cluster_sources"] = seen_sources
        result.append(rep)

    return result


# ---------------------------------------------------------------------------
# LLM threat assessment
# ---------------------------------------------------------------------------

def _chat(system: str, user: str) -> str | None:
    """Send a chat completion to Ollama. Returns response text or None."""
    try:
        resp = requests.post(
            _CHAT_URL,
            json={
                "model":    config.OLLAMA_MODEL,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user",   "content": user},
                ],
                "stream": False,
            },
            timeout=120,
        )
        resp.raise_for_status()
        return resp.json()["message"]["content"].strip()
    except Exception:
        return None


def threat_assessment(
    alerts:           list[dict],
    newsapi_articles: list[dict],
    gdelt_articles:   list[dict],
    ntas_advisories:  list[dict],
    nvd_entries:      list[dict],
    cast_risk:        list[dict] | None = None,
) -> str | None:
    """
    Generate a 2-3 sentence analytical threat assessment for the digest header.
    Returns None if Ollama is unavailable or the response is unusable.
    """
    lines: list[str] = []

    for a in ntas_advisories:
        lines.append(f"[NTAS Advisory] {a['title']}")

    for a in alerts[:8]:
        lines.append(
            f"[Proximity Alert — {a['event_type']}] {a['title']} "
            f"({a['distance_km']:.0f} km from {a['site_name']})"
        )

    # Use clustered titles if available; fall back to raw
    news_combined = (newsapi_articles + gdelt_articles)[:20]
    for a in news_combined:
        lines.append(f"[News] {a['title']}")

    for v in nvd_entries[:4]:
        lines.append(f"[ICS CVE {v.get('severity_raw','?')} CVSS] {v['title'][:100]}")

    if cast_risk:
        period = f"{cast_risk[0]['month_name']} {cast_risk[0]['year']}"
        lines.append(f"[CAST Conflict Forecasts — {period}]")
        for c in cast_risk[:5]:
            dominant = max(
                [("battles", c["battles_forecast"]),
                 ("explosions/remote violence", c["erv_forecast"]),
                 ("civilian attacks", c["vac_forecast"])],
                key=lambda x: x[1],
            )[0]
            avg = c.get("avg_prior")
            trend = ""
            if avg and avg > 0:
                pct = (c["total_forecast"] - avg) / avg * 100
                if abs(pct) > 15:
                    trend = f", {'up' if pct > 0 else 'down'} {abs(pct):.0f}% vs prior 3 months"
            sites_str = ""
            if c.get("sites"):
                names = c["sites"]
                if len(names) <= 10:
                    sites_str = f" Nuclear facilities: {', '.join(names)}."
                else:
                    sites_str = f" Nuclear facilities: {', '.join(names[:8])}, and {len(names) - 8} more."
            lines.append(
                f"  {c['country']}: {c['total_forecast']:,} forecast events "
                f"(primarily {dominant}{trend}).{sites_str}"
            )

    if not lines:
        return None

    system = (
        "You are a concise nuclear security analyst at the Nuclear Threat Initiative (NTI). "
        "Write a 2-3 sentence threat assessment synthesizing today's most significant "
        "developments into a coherent analytical narrative. "
        "Where CAST conflict forecast data is provided, connect elevated regional conflict "
        "levels to the specific nuclear facilities listed for those countries. "
        "Prioritize: active advisories > proximity alerts > breaking news > vulnerabilities. "
        "Be precise and analytical. Do not use bullet points or headers. Plain prose only."
    )
    user = "Today's intelligence items:\n" + "\n".join(f"- {l}" for l in lines)

    result = _chat(system, user)
    if not result or len(result) < 20:
        return None
    # Normalize for Teams Adaptive Card: single line, no special markdown chars
    result = " ".join(result.splitlines()).strip()
    result = result.replace("*", "").replace("_", "").replace("`", "").replace("#", "")
    # Trim at sentence boundary within 1500 chars
    if len(result) > 1500:
        truncated = result[:1500]
        last_stop = max(truncated.rfind("."), truncated.rfind("?"), truncated.rfind("!"))
        result = truncated[:last_stop + 1] if last_stop > 0 else truncated
    return result
