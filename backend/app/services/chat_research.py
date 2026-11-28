"""
Chat Research, URL/Domain Scanner, Platform Knowledge Base, and Built-in Synthesizer.
Provides:
  1. URL and domain extraction from natural-language prompts.
  2. Full URL/domain security scanning (ML XGBoost+SHAP, DNS, WHOIS, HTTP/TLS probe, URL heuristics, web research).
  3. Complete DNS Shield platform knowledge & live database telemetry context.
  4. Built-in unlimited research & explanation engine when OpenRouter is unconfigured or unavailable.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.ml.features import (
    build_evidence_string,
    contains_encoding_pattern,
    extract_per_query_features,
)
from app.models.models import ScanHistory, UserSettings
from app.services import dns_lookup

logger = logging.getLogger(__name__)

# Common file extensions that look like domain TLDs in text (e.g. main.py, logs.csv)
_IGNORED_EXTENSIONS = {
    "py", "ts", "tsx", "js", "jsx", "css", "html", "htm", "json", "md", "txt",
    "csv", "pcap", "pcapng", "yaml", "yml", "toml", "ini", "env", "bat", "sh",
    "pkl", "db", "sqlite", "sql", "log", "png", "jpg", "jpeg", "svg", "gif",
    "pdf", "zip", "gz", "tar", "exe", "dll", "xml", "lock",
}

_SUSPICIOUS_QUERY_KEYS = {
    "token", "cmd", "exec", "command", "payload", "data", "exfil", "shell",
    "redirect", "next", "url", "target", "auth", "key", "session",
}

_SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "zip", "mov", "top", "xyz", "click", "work",
}

PLATFORM_KNOWLEDGE = """
=== DNS SHIELD PLATFORM REFERENCE ===
DNS Shield is an enterprise-grade DNS Tunneling Detection & Threat Intelligence Platform.

1. ARCHITECTURE & TECH STACK:
- Frontend: React 18, TypeScript, Vite, Tailwind CSS, Zustand (theming), Recharts (analytics charts), Lucide Icons.
- Backend: FastAPI (Python), SQLAlchemy + SQLite (`scan_history`, `chat_sessions`, `chat_messages`, `user_settings`), Fernet AES-128 encryption for API keys.
- ML & Explainability: XGBoost binary classifier (300 estimators, max_depth=6, learning_rate=0.05) + SHAP TreeExplainer for per-prediction feature attribution.
- Network & Intel Services: `dnspython` (A, AAAA, CNAME, MX, TXT, NS, SOA), `python-whois` (registrar, creation/expiration, domain age), `scapy` (PCAP packet parsing), HTTP/TLS metadata prober, and multi-source web research (DuckDuckGo + Wikipedia), plus optional OpenRouter LLM streaming.

2. WEBSITE PAGES & FEATURES:
- Dashboard (`/`): Live threat metrics (Total Scans, Flagged Tunneling, High Volume Bursts, Low & Slow Beaconing), 14-day Risk Score Over Time area chart, Benign vs Tunneling classification pie chart, Top Offending Domains, and Recent Flagged Activity.
- Analyze (`/analyze`):
  * Single Query Inspection: Enter any domain/subdomain, query type (`A`, `AAAA`, `TXT`, `MX`, `CNAME`, `NULL`, `PTR`), response code (`NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`), response length, and TTL. Returns Risk Score (0-100), Tunneling Verdict, Confidence %, SHAP feature contributions, and human-readable evidence.
  * Batch CSV Upload: Upload `.csv` logs (`timestamp, source_ip, query_name, query_type, response_code, response_len, ttl`) to classify every row and inspect aggregated detections.
  * PCAP File Upload: Upload `.pcap` / `.pcapng` packet captures (Wireshark/tcpdump). Extracts DNS query packets using Scapy and classifies them automatically.
- AI Chat & Floating AI Chat Box (`/chat` + bottom-right launcher on all pages):
  * Explains how DNS Shield works, its features, ML/SHAP math, and current page context.
  * Automatically scans any URL or domain pasted in chat (runs ML + SHAP + DNS + WHOIS + HTTP/TLS probe + URL structure inspection + web reputation research).
  * Researches and answers cybersecurity, DNS, networking, and general technical questions with unlimited detailed Markdown explanations.
- History (`/history`): Searchable/paginated audit log of all scans, filterable by "Show only flagged records", with one-click **Export Report (HTML)** executive security report and Print support.
- Settings (`/settings`): Theme modes (Dark, Light, System), custom Primary/Accent/Background colors, presets (Cyber Green, Midnight Blue, High Contrast), font size, OpenRouter API key (encrypted at rest) & model selection, and advanced CY-04 Detection Thresholds (Burst Rate qpm, Shannon Entropy bits, Beaconing Variance).

3. DETECTION METHODOLOGY (HYBRID ML + CY-04 HEURISTICS):
- 23 Engineered Features:
  * Entropy: `entropy` (full domain Shannon entropy), `normalized_entropy` (0-1), `ngram_entropy_2` (bigram), `ngram_entropy_3` (trigram), `subdomain_entropy` (leftmost label).
  * Structure: `label_count`, `max_label_length`, `avg_label_length`, `query_length`.
  * Character Composition: `digit_ratio`, `vowel_consonant_ratio`, `contains_base64_pattern` (detects Base64/Base32/Hex payloads).
  * Protocol & Response: `response_len`, `ttl`, `is_nxdomain`, and one-hot query types (`qt_a`, `qt_aaaa`, `qt_txt`, `qt_mx`, `qt_cname`, `qt_null`, `qt_ptr`, `qt_other`).
- Hybrid Risk Score Formula (0-100): `min(100, confidence * 70 + rule_score)` where rule boosts add +20 (entropy > threshold), +15 (Base64/Base32/Hex pattern), +10 (TXT or NULL record), +10 (label_count > 5), +20 (high-volume burst), +15 (low-and-slow beaconing).
- Session Heuristics (CY-04):
  * High-Volume Burst: Query rate > Burst Threshold (default 50 qpm) or burst z-score > 3.0.
  * Low-and-Slow Beaconing: Interval std-dev < Beaconing Threshold (default 0.1s) + elevated entropy (>3.0) + high unique subdomain ratio (>0.7).

4. QUICK TEST EXAMPLES:
- Suspicious Tunneling Sample: `aGVsbG93b3JsZHRlc3RkYXRh.evil-tunnel.net` (especially with `TXT` or `NULL`).
- Benign Sample: `www.google.com` (`A`).
=== END PLATFORM REFERENCE ===
"""


def extract_target_from_message(message: str) -> Optional[Dict[str, Any]]:
    """
    Extract the primary URL or domain from a user message.
    Ignores common source/data file extensions (e.g. .py, .csv, .pcap, .tsx).
    """
    if not message:
        return None

    # 1. Explicit URL match (http:// or https://)
    url_re = re.compile(r"(https?://[^\s<>\"'`\)\]]+)", re.IGNORECASE)
    url_matches = url_re.findall(message)
    for raw_url in url_matches:
        cleaned = raw_url.rstrip(".,;:!?\"'")
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower().strip(".")
        if not host:
            continue
        return {
            "raw_input": cleaned,
            "is_url": True,
            "scheme": parsed.scheme.lower(),
            "domain": host,
            "port": parsed.port,
            "path": parsed.path or "/",
            "query": parsed.query or "",
        }

    # 2. Bare domain / hostname match (e.g. aGVsbG8.evil-tunnel.net or google.com/test)
    domain_re = re.compile(
        r"\b([a-zA-Z0-9](?:[a-zA-Z0-9\-_]{0,62}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-_]{0,62}[a-zA-Z0-9])?)+)(/[^\s<>\"'`]*)?\b"
    )
    for match in domain_re.finditer(message):
        host = match.group(1).lower().strip(".")
        path_part = match.group(2) or ""
        parts = host.split(".")
        tld = parts[-1]

        # Skip version numbers like 1.0.0 or file names like script.py / data.csv
        if all(p.isdigit() for p in parts):
            # Allow valid IPv4 addresses only if explicitly scanned with intent or path
            try:
                ipaddress.ip_address(host)
            except ValueError:
                continue
        elif tld in _IGNORED_EXTENSIONS:
            continue
        elif len(tld) < 2 or not tld.isalpha():
            continue

        if len(host) < 4:
            continue

        raw_input = f"{host}{path_part}"
        return {
            "raw_input": raw_input,
            "is_url": bool(path_part),
            "scheme": "https" if path_part else "",
            "domain": host,
            "port": None,
            "path": path_part or "/",
            "query": "",
        }

    return None


def inspect_url_structure(target: Dict[str, Any], features: Dict[str, Any]) -> List[Dict[str, str]]:
    """Inspect structural URL & hostname indicators for security anomalies."""
    signals: List[Dict[str, str]] = []
    domain = target["domain"]
    raw_input = target["raw_input"]
    scheme = target.get("scheme", "")
    path = target.get("path", "")
    query = target.get("query", "")
    port = target.get("port")

    if scheme == "http":
        signals.append({
            "severity": "medium",
            "label": "Unencrypted HTTP Scheme",
            "detail": "URL uses plaintext HTTP instead of HTTPS/TLS.",
        })

    if port and port not in (80, 443):
        signals.append({
            "severity": "medium",
            "label": f"Non-Standard Port ({port})",
            "detail": f"Service runs on uncommon port {port}, which can indicate C2 or staging endpoints.",
        })

    try:
        ipaddress.ip_address(domain)
        signals.append({
            "severity": "high",
            "label": "Direct IP Hostname",
            "detail": "Uses a raw IP address instead of a registered domain name.",
        })
    except ValueError:
        pass

    if "xn--" in domain:
        signals.append({
            "severity": "high",
            "label": "Punycode / IDN Homograph Risk",
            "detail": "Hostname contains `xn--` punycode encoding, sometimes used in lookalike phishing domains.",
        })

    if "@" in raw_input:
        signals.append({
            "severity": "high",
            "label": "Credential / Userinfo Obfuscation (@)",
            "detail": "Contains `@` inside the URL authority, often used to mask the true destination host.",
        })

    tld = domain.split(".")[-1] if "." in domain else ""
    if tld in _SUSPICIOUS_TLDS:
        signals.append({
            "severity": "medium",
            "label": f"High-Abuse TLD (.{tld})",
            "detail": f"Top-level domain `.{tld}` frequently appears in disposable phishing or C2 infrastructure.",
        })

    if features.get("contains_base64_pattern"):
        signals.append({
            "severity": "high",
            "label": "Encoded Payload in Subdomain",
            "detail": "Leftmost subdomain matches Base64/Base32/Hex encoding (classic DNS tunneling signature).",
        })

    if features.get("entropy", 0) > 3.5:
        signals.append({
            "severity": "high",
            "label": f"High Domain Entropy ({features['entropy']:.2f} bits)",
            "detail": "Character randomness exceeds normal dictionary domain thresholds (3.5 bits).",
        })

    if features.get("label_count", 0) > 5:
        signals.append({
            "severity": "medium",
            "label": f"Deep Subdomain Nesting ({features['label_count']} labels)",
            "detail": "Excessive dot-separated labels are commonly used to chunk exfiltrated data.",
        })

    if len(raw_input) > 120:
        signals.append({
            "severity": "medium",
            "label": f"Long URL ({len(raw_input)} chars)",
            "detail": "Unusually long URLs can carry encoded tokens, redirects, or exfiltration payloads.",
        })

    if query:
        q_lower = query.lower()
        matched_keys = [k for k in _SUSPICIOUS_QUERY_KEYS if f"{k}=" in q_lower]
        if matched_keys:
            signals.append({
                "severity": "low",
                "label": f"Sensitive Query Parameters ({', '.join(matched_keys)})",
                "detail": "Query string includes token/command/redirect parameters worth reviewing.",
            })

    if contains_encoding_pattern(path.strip("/").split("/")[-1] if path.strip("/") else ""):
        signals.append({
            "severity": "medium",
            "label": "Encoded Segment in URL Path",
            "detail": "URL path segment resembles Base64/Hex-encoded data.",
        })

    if not signals:
        signals.append({
            "severity": "clean",
            "label": "No Structural URL Anomalies",
            "detail": "Hostname length, entropy, scheme, and path structure appear normal.",
        })

    return signals


def _run_ml_scan_sync(
    domain: str,
    burst_t: float,
    entropy_t: float,
    beacon_t: float,
) -> Dict[str, Any]:
    """Run XGBoost + SHAP classification, falling back cleanly to rule-based scoring if ML libs fail."""
    try:
        from app.ml.classifier import classify_single

        return classify_single(
            query_name=domain,
            query_type="A",
            response_code="NOERROR",
            response_len=0,
            ttl=300,
            burst_threshold=burst_t,
            entropy_threshold=entropy_t,
            beaconing_threshold=beacon_t,
        )
    except Exception as e:
        logger.warning(f"ML classifier unavailable, using deterministic feature engine: {e}")
        features = extract_per_query_features(query_name=domain, query_type="A")
        rule_score = 0.0
        if features.get("entropy", 0) > entropy_t:
            rule_score += 35.0
        if features.get("contains_base64_pattern"):
            rule_score += 30.0
        if features.get("label_count", 0) > 5:
            rule_score += 20.0
        if features.get("digit_ratio", 0) > 0.25:
            rule_score += 15.0
        risk_score = min(100.0, rule_score)
        is_tunneling = risk_score >= 50.0
        confidence = risk_score / 100.0
        top_contrib = [
            {"feature": "entropy", "value": float(features["entropy"]), "impact": float(features["entropy"] / 5.0)},
            {"feature": "subdomain_entropy", "value": float(features["subdomain_entropy"]), "impact": float(features["subdomain_entropy"] / 5.0)},
            {"feature": "contains_base64_pattern", "value": float(features["contains_base64_pattern"]), "impact": float(features["contains_base64_pattern"] * 0.8)},
            {"feature": "query_length", "value": float(features["query_length"]), "impact": float(features["query_length"] / 100.0)},
        ]
        evidence = build_evidence_string(features, is_tunneling, risk_score, top_contrib)
        return {
            "query_name": domain,
            "is_tunneling": is_tunneling,
            "confidence": confidence,
            "risk_score": risk_score,
            "high_volume_flag": False,
            "low_and_slow_flag": False,
            "evidence_text": evidence,
            "feature_contributions": top_contrib,
            "raw_features": {k: v for k, v in features.items() if not k.startswith("_")},
        }


async def scan_url_or_domain(target: Dict[str, Any], db: Session, save_to_history: bool = True) -> Dict[str, Any]:
    """
    Execute complete parallel security scan on an extracted URL or domain:
      - ML XGBoost + SHAP classification
      - Live DNS resolution (A, AAAA, CNAME, MX, TXT, NS, SOA)
      - WHOIS registration lookup
      - HTTP/TLS metadata probe
      - URL structural inspection
      - Web reputation & site purpose research
    """
    settings = db.query(UserSettings).filter(UserSettings.id == 1).first()
    burst_t = settings.burst_threshold if settings else 50.0
    entropy_t = settings.entropy_threshold if settings else 3.5
    beacon_t = settings.beaconing_threshold if settings else 0.1

    domain = target["domain"]
    raw_input = target["raw_input"]

    loop = asyncio.get_event_loop()
    ml_task = loop.run_in_executor(None, _run_ml_scan_sync, domain, burst_t, entropy_t, beacon_t)
    lookup_task = asyncio.create_task(dns_lookup.full_domain_lookup(domain))
    http_task = asyncio.create_task(dns_lookup.probe_http_metadata(raw_input, domain))

    ml_result, lookup_data, http_info = await asyncio.gather(ml_task, lookup_task, http_task)

    raw_features = ml_result.get("raw_features", {})
    url_signals = inspect_url_structure(target, raw_features)

    # Combine ML risk score with DNS/WHOIS/URL structural findings
    combined_risk = float(ml_result.get("risk_score", 0.0))
    dns_records = lookup_data.get("dns_records", [])
    whois_info = lookup_data.get("whois", {})

    high_signals = sum(1 for s in url_signals if s["severity"] == "high")
    med_signals = sum(1 for s in url_signals if s["severity"] == "medium")
    combined_risk = min(100.0, combined_risk + high_signals * 12.0 + med_signals * 5.0)

    age_days = whois_info.get("age_days")
    if age_days is not None and age_days < 30:
        combined_risk = min(100.0, combined_risk + 15.0)

    if not dns_records and not http_info.get("reachable"):
        # Unresolved domain — slight bump if entropy is already elevated
        if raw_features.get("entropy", 0) > entropy_t:
            combined_risk = min(100.0, combined_risk + 10.0)

    if combined_risk >= 65 or ml_result.get("is_tunneling"):
        verdict = "High"
    elif combined_risk >= 35:
        verdict = "Medium"
    else:
        verdict = "Low"

    if save_to_history:
        try:
            scan_row = ScanHistory(
                source_type="chat_scan",
                input_ref=raw_input[:250],
                risk_score=combined_risk,
                is_tunneling=bool(ml_result.get("is_tunneling")),
                high_volume_flag=bool(ml_result.get("high_volume_flag", False)),
                low_and_slow_flag=bool(ml_result.get("low_and_slow_flag", False)),
                evidence_text=ml_result.get("evidence_text"),
                raw_features_json=json.dumps(raw_features),
                created_at=datetime.utcnow(),
            )
            db.add(scan_row)
            db.commit()
        except Exception as e:
            logger.warning(f"Could not save chat scan to history: {e}")

    return {
        "target": target,
        "domain": domain,
        "raw_input": raw_input,
        "verdict": verdict,
        "combined_risk_score": round(combined_risk, 1),
        "ml_result": ml_result,
        "dns_records": dns_records,
        "whois": whois_info,
        "http_info": http_info,
        "url_signals": url_signals,
        "web_summary": lookup_data.get("web_summary", ""),
        "web_results": lookup_data.get("web_results", []),
    }


def get_platform_context(db: Session, page_context: Optional[str] = None) -> Dict[str, Any]:
    """Gather live telemetry & user settings so the AI understands current system state."""
    total_scans = db.query(ScanHistory).count()
    flagged_count = db.query(ScanHistory).filter(ScanHistory.is_tunneling == True).count()
    high_vol = db.query(ScanHistory).filter(ScanHistory.high_volume_flag == True).count()
    low_slow = db.query(ScanHistory).filter(ScanHistory.low_and_slow_flag == True).count()
    settings = db.query(UserSettings).filter(UserSettings.id == 1).first()

    return {
        "page_context": page_context or "general",
        "total_scans": total_scans,
        "flagged_count": flagged_count,
        "high_volume_count": high_vol,
        "low_and_slow_count": low_slow,
        "thresholds": {
            "burst_threshold": settings.burst_threshold if settings else 50.0,
            "entropy_threshold": settings.entropy_threshold if settings else 3.5,
            "beaconing_threshold": settings.beaconing_threshold if settings else 0.1,
        },
        "model": settings.openrouter_model if settings else "openai/gpt-4o-mini",
        "has_openrouter_key": bool(settings and settings.openrouter_api_key_encrypted),
    }


def build_scan_metadata(
    scan_data: Optional[Dict[str, Any]] = None,
    research_results: Optional[List[Dict[str, str]]] = None,
    engine_mode: str = "builtin_research",
) -> Optional[str]:
    """Serialize structured card metadata for the frontend chat UI."""
    if not scan_data and not research_results:
        return None

    payload: Dict[str, Any] = {"engine_mode": engine_mode}
    if scan_data:
        ml = scan_data["ml_result"]
        whois = scan_data["whois"]
        http = scan_data["http_info"]
        payload["scan"] = {
            "raw_input": scan_data["raw_input"],
            "domain": scan_data["domain"],
            "verdict": scan_data["verdict"],
            "risk_score": scan_data["combined_risk_score"],
            "ml_risk_score": round(float(ml.get("risk_score", 0.0)), 1),
            "ml_confidence": round(float(ml.get("confidence", 0.0)) * 100, 1),
            "is_tunneling": bool(ml.get("is_tunneling")),
            "evidence_text": ml.get("evidence_text", ""),
            "top_features": ml.get("feature_contributions", [])[:5],
            "raw_features": {
                "entropy": round(float(ml.get("raw_features", {}).get("entropy", 0.0)), 3),
                "subdomain_entropy": round(float(ml.get("raw_features", {}).get("subdomain_entropy", 0.0)), 3),
                "query_length": ml.get("raw_features", {}).get("query_length", 0),
                "label_count": ml.get("raw_features", {}).get("label_count", 0),
                "contains_base64_pattern": bool(ml.get("raw_features", {}).get("contains_base64_pattern", 0)),
            },
            "dns_records": scan_data["dns_records"][:15],
            "whois": {
                "registrar": whois.get("registrar"),
                "creation_date": whois.get("creation_date"),
                "age_days": whois.get("age_days"),
                "org": whois.get("org"),
                "country": whois.get("country"),
            },
            "http_info": http,
            "url_signals": scan_data["url_signals"],
            "web_summary": scan_data.get("web_summary", ""),
        }
        if scan_data.get("web_results"):
            payload["research_links"] = scan_data["web_results"][:5]
    elif research_results:
        payload["research_links"] = research_results[:5]

    return json.dumps(payload)


def _format_platform_guide(query_lower: str, platform_ctx: Dict[str, Any]) -> str:
    """Generate rich, thorough documentation about DNS Shield tailored to the user's question."""
    t = platform_ctx["thresholds"]
    page = platform_ctx.get("page_context", "/")
    sections: List[str] = [
        "## DNS Shield — Platform Guide & Technical Deep Dive\n",
        (
            "DNS Shield is an AI-assisted **DNS Tunneling Detection & Threat Intelligence Platform** "
            "designed to spot hidden data exfiltration, covert Command-and-Control (C2) channels, and suspicious domains/URLs "
            "that bypass traditional port-53 firewalls."
        ),
        "\n### 1. Core Features & Pages",
        "| Page | Route | What It Does |",
        "|---|---|---|",
        "| **Dashboard** | `/` | Real-time threat overview: total scans, tunneling detections, burst & beaconing counts, 14-day risk chart, traffic pie chart, and top offending domains. |",
        "| **Analyze** | `/analyze` | Inspect **Single Queries**, **Batch CSV Logs** (`timestamp, source_ip, query_name, query_type, response_code, response_len, ttl`), or **Wireshark `.pcap` / `.pcapng`** captures with SHAP explainability. |",
        "| **AI Intelligence Chat** | `/chat` & Floating Chat Box | Interactive assistant & URL scanner: paste any URL/domain for live ML + DNS + WHOIS + HTTP + Web Research scanning, or ask unlimited cybersecurity & platform questions. |",
        "| **History** | `/history` | Paginated audit log of all scans (including chat URL scans), filterable to flagged threats, with one-click **Export Report (HTML)** executive reporting. |",
        "| **Settings** | `/settings` | Customize UI theme (Cyber Green, Midnight Blue, High Contrast, Light), font size, OpenRouter LLM key & model, and CY-04 detection thresholds. |",
        "\n### 2. How Detection Works Under the Hood",
        "1. **Feature Extraction (23 Signals):** Computes **Shannon Entropy**, **Normalized Entropy**, **Bigram & Trigram Entropy**, **Subdomain Entropy**, **Label Count**, **Max/Avg Label Length**, **Digit Ratio**, **Vowel-to-Consonant Ratio**, **Base64/Base32/Hex pattern regex**, **TTL**, **Response Length**, **NXDOMAIN flag**, and **Query Type** (`A`, `AAAA`, `TXT`, `MX`, `CNAME`, `NULL`, `PTR`).",
        "2. **XGBoost Classifier + SHAP Explainability:** A gradient-boosted decision tree predicts tunneling probability (`0–100%`), while **SHAP TreeExplainer** calculates the exact positive or negative contribution of each feature.",
        "3. **Hybrid Risk Score (`0–100`):** Combines ML confidence with deterministic rule boosts (`min(100, confidence * 70 + rule_score)`):",
        f"   - **Entropy > {t['entropy_threshold']} bits:** `+20` points",
        "   - **Base64 / Base32 / Hex encoded subdomain:** `+15` points",
        "   - **TXT or NULL query type:** `+10` points",
        "   - **Deep subdomain nesting (> 5 labels):** `+10` points",
        f"   - **High-Volume Burst (> {t['burst_threshold']} qpm):** `+20` points",
        f"   - **Low-and-Slow Beaconing (interval std-dev < {t['beaconing_threshold']}s):** `+15` points",
        "\n### 3. Live Workspace Telemetry (Your Instance)",
        f"- **Current Page Context:** `{page}`",
        f"- **Total Scans Recorded:** `{platform_ctx['total_scans']}` (`{platform_ctx['flagged_count']}` flagged as tunneling, `{platform_ctx['high_volume_count']}` high-volume bursts, `{platform_ctx['low_and_slow_count']}` low-and-slow beacons)",
        f"- **Active Thresholds:** Entropy `{t['entropy_threshold']}` bits · Burst `{t['burst_threshold']}` qpm · Beaconing `{t['beaconing_threshold']}s`",
        "\n### 4. Try Scanning or Testing Right Here",
        "- Paste any URL or domain directly into this chat box (for example: `https://aGVsbG93b3JsZHRlc3RkYXRh.evil-tunnel.net` or `https://github.com`) to trigger a full live scan.",
        "- Or test in **Analyze → Single Query** using `aGVsbG93b3JsZHRlc3RkYXRh.evil-tunnel.net` with `TXT` vs `www.google.com` with `A`.",
    ]
    return "\n".join(sections)


def _format_url_scan_report(scan_data: Dict[str, Any]) -> str:
    """Format a comprehensive, detailed Markdown security dossier for a scanned URL/domain."""
    domain = scan_data["domain"]
    raw_input = scan_data["raw_input"]
    verdict = scan_data["verdict"]
    risk = scan_data["combined_risk_score"]
    ml = scan_data["ml_result"]
    feats = ml.get("raw_features", {})
    dns_records = scan_data["dns_records"]
    whois = scan_data["whois"]
    http = scan_data["http_info"]
    signals = scan_data["url_signals"]
    web_results = scan_data.get("web_results", [])

    lines: List[str] = [
        f"## Full URL & DNS Security Scan: `{raw_input}`\n",
        f"**Overall Threat Verdict:** **{verdict} Risk** (`{risk}/100`)  ",
        f"**Target Hostname:** `{domain}` · **ML Tunneling Classifier:** `{'FLAGGED (Tunneling/C2)' if ml.get('is_tunneling') else 'CLEAN'}` (`{ml.get('confidence', 0)*100:.1f}%` confidence)\n",
        f"> {ml.get('evidence_text', '')}\n",
        "### 1. Machine Learning & Lexical Feature Metrics",
        "| Metric | Observed Value | Baseline / Interpretation |",
        "|---|---|---|",
        f"| **Shannon Entropy (Full Domain)** | `{feats.get('entropy', 0):.3f}` bits | Normal domains ~`1.5–2.8`; >`3.5` suggests encoding/randomness |",
        f"| **Subdomain Entropy** | `{feats.get('subdomain_entropy', 0):.3f}` bits | Measures leftmost label randomness |",
        f"| **Normalized Entropy** | `{feats.get('normalized_entropy', 0):.3f}` | Scale `0.0–1.0` independent of string length |",
        f"| **Bigram / Trigram Entropy** | `{feats.get('ngram_entropy_2', 0):.3f}` / `{feats.get('ngram_entropy_3', 0):.3f}` | Detects non-dictionary character transitions |",
        f"| **Query Length & Labels** | `{feats.get('query_length', 0)}` chars · `{feats.get('label_count', 0)}` labels | Max label length: `{feats.get('max_label_length', 0)}` chars |",
        f"| **Digit Ratio** | `{feats.get('digit_ratio', 0)*100:.1f}%` | High numeric ratio can signal hex/DGA payloads |",
        f"| **Encoding Pattern (Base64/32/Hex)** | `{'Detected' if feats.get('contains_base64_pattern') else 'None'}` | Signature check for `iodine` / `dnscat2` style chunks |",
    ]

    top_feats = ml.get("feature_contributions", [])
    if top_feats:
        lines.append("\n### 2. Top SHAP Feature Drivers")
        for f in top_feats[:5]:
            direction = "increases risk" if f["impact"] > 0 else "reduces risk"
            lines.append(
                f"- **`{f['feature']}`** = `{f['value']:.3f}` (SHAP impact: `{f['impact']:+.3f}` — {direction})"
            )

    lines.append("\n### 3. URL & Structural Security Signals")
    for sig in signals:
        icon = "🔴" if sig["severity"] == "high" else ("🟠" if sig["severity"] == "medium" else ("🔵" if sig["severity"] == "low" else "🟢"))
        lines.append(f"- {icon} **{sig['label']}**: {sig['detail']}")

    lines.append("\n### 4. Live DNS Infrastructure Records")
    if dns_records:
        lines.append("| Record Type | Value |")
        lines.append("|---|---|")
        for r in dns_records[:15]:
            val = str(r["value"]).replace("|", "\\|")
            lines.append(f"| `{r['record_type']}` | `{val}` |")
    else:
        lines.append("- No live DNS records resolved (`NXDOMAIN`, timeout, or non-existent domain).")

    lines.append("\n### 5. WHOIS & Registration Intelligence")
    lines.append(f"- **Registrar:** {whois.get('registrar') or 'Unavailable / Private'}")
    lines.append(f"- **Created:** {whois.get('creation_date') or 'Unknown'}" + (f" (**Age:** `{whois['age_days']} days`)" if whois.get("age_days") is not None else ""))
    if whois.get("expiration_date"):
        lines.append(f"- **Expires:** {whois['expiration_date']}")
    lines.append(f"- **Organization / Country:** {whois.get('org') or 'Not public'} / {whois.get('country') or 'Unknown'}")

    lines.append("\n### 6. Live HTTP / TLS Endpoint Probe")
    if http.get("reachable"):
        sec = http.get("security_headers", {})
        lines.append(f"- **HTTP Status:** `{http.get('status_code')}` (`{'HTTPS/TLS' if http.get('uses_https') else 'Plaintext HTTP'}`)")
        lines.append(f"- **Final URL:** `{http.get('final_url')}`" + (" *(redirected)*" if http.get("redirected") else ""))
        if http.get("title"):
            lines.append(f"- **Page Title:** {http['title']}")
        if http.get("description"):
            lines.append(f"- **Meta Description:** {http['description']}")
        if http.get("server"):
            lines.append(f"- **Server Header:** `{http['server']}`")
        lines.append(
            f"- **Security Headers:** HSTS=`{'Yes' if sec.get('strict_transport_security') else 'No'}` · "
            f"CSP=`{'Yes' if sec.get('content_security_policy') else 'No'}` · "
            f"X-Frame-Options=`{sec.get('x_frame_options') or 'Missing'}`"
        )
    else:
        reason = http.get("skipped_reason") or http.get("error") or "Unreachable"
        lines.append(f"- **Status:** Endpoint not reachable via HTTP/HTTPS ({reason}).")

    if web_results or scan_data.get("web_summary"):
        lines.append("\n### 7. Web Reputation & Background Research")
        if scan_data.get("web_summary"):
            lines.append(f"- **Summary:** {scan_data['web_summary']}")
        for wr in web_results[:4]:
            lines.append(f"- [{wr['title']}]({wr['url']}) *({wr['source']})*: {wr['snippet']}")

    lines.append("\n### 8. Recommended Next Actions")
    if verdict == "High":
        lines.extend([
            "- **Block & Isolate:** Block queries to this domain at your recursive DNS resolver / firewall and inspect host process logs for DNS tunneling agents (`iodine`, `dnscat2`, `cobaltstrike`).",
            "- **Check Temporal Logs:** Upload the host's DNS logs or `.pcap` capture to the **Analyze** page to check for burst rate (`>50 qpm`) or low-and-slow beaconing.",
        ])
    elif verdict == "Medium":
        lines.extend([
            "- **Verify Legitimacy:** Review whether the subdomain is an automated CDN, anti-spam verification token, or tracking pixel before whitelisting.",
            "- **Monitor Frequency:** Track query cadence and `TXT`/`NULL` record ratios in **History**.",
        ])
    else:
        lines.extend([
            "- **Low Risk Observed:** No strong DNS tunneling or structural URL red flags were found. Continue standard monitoring if the domain is unfamiliar.",
        ])

    return "\n".join(lines)


def _built_in_cyber_topic(query_lower: str) -> Optional[str]:
    """Rich built-in technical knowledge for core cybersecurity & DNS topics."""
    if any(k in query_lower for k in ("iodine", "dnscat", "dns2tcp", "tunneling tool", "how dns tunneling work", "what is dns tunneling")):
        return (
            "### Deep Dive: How DNS Tunneling Works & Common Tools\n"
            "DNS (Port 53 UDP/TCP) is almost universally allowed out of corporate networks for name resolution. "
            "**DNS Tunneling** abuses this trust by encapsulating non-DNS traffic (SSH, TCP, C2 commands, or stolen files) inside DNS queries and responses:\n\n"
            "1. **Upstream Exfiltration (Query Subdomains):** Data is sliced into chunks, encoded in **Base64, Base32, or Hex**, and prepended as subdomains (e.g., `4a6f686e20446f65.c2.attacker.com`).\n"
            "2. **Recursive Forwarding:** Your local DNS resolver cannot find the random subdomain in cache, so it forwards the query iteratively until it reaches the attacker's **Authoritative Nameserver**.\n"
            "3. **Downstream C2 (Response Records):** The attacker's server decodes the query and replies using high-capacity records like **`TXT`**, **`NULL`**, or **`CNAME`** with near-zero **TTL (`0–10s`)** to prevent caching.\n\n"
            "**Common Tunneling Utilities:**\n"
            "- **`iodine`:** IPv4-over-DNS tunnel supporting `NULL` and `TXT` records with Base32/Base64/Base128 encoding.\n"
            "- **`dnscat2`:** Encrypted C2 channel over `TXT`, `MX`, `CNAME`, `A`, and `AAAA` records.\n"
            "- **`dns2tcp`:** Lightweight TCP-over-DNS proxy using `TXT` / `KEY` records.\n"
            "- **APT Low-and-Slow Beacons:** Periodic queries (e.g., every 60s with std-dev `<0.1s`) designed to evade volume-based thresholds."
        )
    if any(k in query_lower for k in ("entropy", "shannon", "shap", "xgboost", "machine learning", "ml model")):
        return (
            "### Deep Dive: Entropy Math, XGBoost & SHAP in DNS Shield\n"
            "- **Shannon Entropy ($H$):** Measures randomness per character:\n"
            "  `H(X) = -sum(p(x) * log2(p(x)))`\n"
            "  Human-readable labels (`www`, `google`, `mail`) typically measure `1.5–2.8` bits. Encrypted or Base64-encoded payloads (`aGVsbG93b3JsZA`) jump to `3.5–4.6+` bits.\n"
            "- **N-Gram & Normalized Entropy:** Bigram/trigram entropy catches unnatural character transitions (e.g., `qxz` or `9k2`), while normalized entropy (`0.0–1.0`) prevents short labels from hiding.\n"
            "- **XGBoost + SHAP:** Instead of a black-box score, SHAP computes exact additive feature contributions for every query so SOC analysts see *why* a domain scored `88/100` (e.g., `entropy +0.42`, `contains_base64_pattern +0.31`, `qt_txt +0.18`)."
        )
    if any(k in query_lower for k in ("prevent", "mitigate", "mitigation", "block", "defend", "protect")):
        return (
            "### Defending Against DNS Tunneling & Malicious URLs\n"
            "1. **Egress DNS Control:** Force all endpoints to use internal recursive resolvers and block direct outbound Port 53 (`UDP/TCP`) & unauthorized DoH/DoT resolvers.\n"
            "2. **Inspect High-Risk Record Types:** Alert on anomalous **`TXT`**, **`NULL`**, and high-frequency **`NXDOMAIN`** bursts.\n"
            "3. **Deploy Entropy & Cadence Analytics:** Flag subdomains with Shannon entropy `> 3.5`, unique subdomain ratio `> 0.7`, or low-variance periodic beaconing.\n"
            "4. **Response Policy Zones (RPZ) & Threat Feeds:** Sinkhole newly registered domains (`age < 30 days`) and known C2 infrastructure."
        )
    return None


def build_local_unlimited_response(
    user_message: str,
    scan_data: Optional[Dict[str, Any]],
    research_data: Optional[Dict[str, Any]],
    platform_ctx: Dict[str, Any],
) -> str:
    """
    Generate an unrestricted, comprehensive, well-structured Markdown response
    using live scan data, live multi-source web research, and platform knowledge.
    """
    q_lower = user_message.lower().strip()

    # 1. URL / Domain Scan Dossier
    if scan_data:
        return _format_url_scan_report(scan_data)

    # 2. Platform / Website Questions
    platform_keywords = (
        "this website", "this site", "this platform", "dns shield", "how does it work",
        "how it works", "features", "feature", "what can you do", "help me", "guide",
        "dashboard", "analyze page", "history page", "settings page", "pcap", "csv",
        "cy-04", "threshold", "explain page", "current page",
    )
    is_platform_query = any(k in q_lower for k in platform_keywords)
    if is_platform_query:
        base = _format_platform_guide(q_lower, platform_ctx)
        cyber_extra = _built_in_cyber_topic(q_lower)
        if cyber_extra:
            return f"{base}\n\n---\n\n{cyber_extra}"
        return base

    # 3. General / Cybersecurity / Unlimited Research Questions
    parts: List[str] = [f"## Research & Analysis: {user_message.strip()}\n"]

    cyber_section = _built_in_cyber_topic(q_lower)
    if cyber_section:
        parts.append(cyber_section)

    instant = (research_data or {}).get("instant_summary", "")
    results = (research_data or {}).get("results", [])

    if instant:
        parts.append("\n### Key Overview\n" + instant)

    if results:
        parts.append("\n### Live Web Research Findings")
        for idx, item in enumerate(results, 1):
            parts.append(
                f"{idx}. **[{item['title']}]({item['url']})** *({item['source']})*\n"
                f"   {item['snippet']}"
            )
    elif not cyber_section and not instant:
        parts.append(
            "I searched live web sources for your question, but external search returned limited snippets right now. "
            "You can also add an **OpenRouter API key** in **Settings → AI Configuration** for unrestricted generative reasoning across any topic, "
            "or paste any **URL / domain** here for an instant live ML + DNS + WHOIS + HTTP scan!"
        )

    parts.append(
        "\n---\n"
        "*Tip: Paste any URL or domain (e.g. `https://example.com` or `aGVsbG93b3JsZA.evil-tunnel.net`) "
        "to run a full DNS Shield ML + DNS + WHOIS + HTTP inspection, or ask anything about how DNS Shield works.*"
    )
    return "\n".join(parts)

