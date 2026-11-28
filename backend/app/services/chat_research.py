"""
Chat Research, URL/Domain Scanner, Agentic Task Executor, Platform Knowledge Base,
and Conversational Synthesizer.
Works realistically both with OpenRouter and completely offline/keyless via:
  1. Multi-URL/domain extraction & full live scanning (ML + DNS + WHOIS + HTTP + Web).
  2. Real platform task execution (theme switching, threshold tuning, navigation,
     scan history queries, Base64/Hex/entropy utilities, demo scans).
  3. Multi-turn conversational memory & follow-up Q&A on previous scans/topics.
  4. Natural, helpful dialogue + multi-source web research synthesis.
"""
from __future__ import annotations

import ast
import asyncio
import base64
import ipaddress
import json
import logging
import operator
import re
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.ml.features import (
    build_evidence_string,
    contains_encoding_pattern,
    extract_per_query_features,
    shannon_entropy,
)
from app.models.models import ScanHistory, UserSettings
from app.services import dns_lookup

logger = logging.getLogger(__name__)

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
- Network & Intel Services: `dnspython` (A, AAAA, CNAME, MX, TXT, NS, SOA), `python-whois` (registrar, creation/expiration, domain age), `scapy` (PCAP packet parsing), HTTP/TLS metadata prober, and multi-source web research (DuckDuckGo + Wikipedia).

2. WEBSITE PAGES & FEATURES:
- Dashboard (`/`): Live threat metrics (Total Scans, Flagged Tunneling, High Volume Bursts, Low & Slow Beaconing), 14-day Risk Score Over Time area chart, Benign vs Tunneling classification pie chart, Top Offending Domains, and Recent Flagged Activity.
- Analyze (`/analyze`):
  * Single Query Inspection: Inspects query name, query type (`A`, `AAAA`, `TXT`, `MX`, `CNAME`, `NULL`, `PTR`), response code, response length, and TTL with Risk Score (0-100), SHAP contributions, and evidence.
  * Batch CSV Upload: Upload `.csv` logs (`timestamp, source_ip, query_name, query_type, response_code, response_len, ttl`).
  * PCAP File Upload: Upload `.pcap` / `.pcapng` Wireshark/tcpdump captures; extracts DNS queries with Scapy and classifies them.
- AI Chat & Floating AI Chat Box (`/chat` + bottom-right widget on all pages):
  * Answers questions about DNS Shield, cybersecurity, and general topics.
  * Automatically scans any URL or domain pasted in chat (ML + DNS + WHOIS + HTTP + URL structure + Web Research).
  * Executes workspace tasks directly from chat (theme changes, threshold updates, page navigation, scan history queries, Base64/entropy tools).
- History (`/history`): Paginated audit log of all scans, filterable to flagged threats, with one-click **Export Report (HTML)** executive reporting.
- Settings (`/settings`): Theme modes (Dark, Light, System), custom colors & presets (Cyber Green, Midnight Blue, High Contrast), font size, OpenRouter LLM config, and CY-04 thresholds.

3. DETECTION METHODOLOGY (HYBRID ML + CY-04 HEURISTICS):
- 23 Engineered Features: `entropy`, `normalized_entropy`, `ngram_entropy_2`, `ngram_entropy_3`, `subdomain_entropy`, `label_count`, `max_label_length`, `avg_label_length`, `query_length`, `digit_ratio`, `vowel_consonant_ratio`, `contains_base64_pattern`, `response_len`, `ttl`, `is_nxdomain`, and one-hot query types.
- Hybrid Risk Score Formula (0-100): `min(100, confidence * 70 + rule_score)`.
- Session Heuristics (CY-04): High-Volume Burst (>50 qpm default) and Low-and-Slow Beaconing (interval std-dev <0.1s + entropy >3.0 + unique subdomain ratio >0.7).
=== END PLATFORM REFERENCE ===
"""


def extract_all_targets_from_message(message: str) -> List[Dict[str, Any]]:
    """Extract up to 3 distinct URLs or domains from a user message."""
    if not message:
        return []

    targets: List[Dict[str, Any]] = []
    seen_domains = set()

    url_re = re.compile(r"(https?://[^\s<>\"'`\)\]]+)", re.IGNORECASE)
    for raw_url in url_re.findall(message):
        cleaned = raw_url.rstrip(".,;:!?\"'")
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower().strip(".")
        if not host or host in seen_domains:
            continue
        seen_domains.add(host)
        targets.append({
            "raw_input": cleaned,
            "is_url": True,
            "scheme": parsed.scheme.lower(),
            "domain": host,
            "port": parsed.port,
            "path": parsed.path or "/",
            "query": parsed.query or "",
        })

    domain_re = re.compile(
        r"\b([a-zA-Z0-9](?:[a-zA-Z0-9\-_]{0,62}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-_]{0,62}[a-zA-Z0-9])?)+)(/[^\s<>\"'`]*)?\b"
    )
    for match in domain_re.finditer(message):
        host = match.group(1).lower().strip(".")
        path_part = match.group(2) or ""
        if host in seen_domains:
            continue
        parts = host.split(".")
        tld = parts[-1]

        if all(p.isdigit() for p in parts):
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

        seen_domains.add(host)
        targets.append({
            "raw_input": f"{host}{path_part}",
            "is_url": bool(path_part),
            "scheme": "https" if path_part else "",
            "domain": host,
            "port": None,
            "path": path_part or "/",
            "query": "",
        })

    return targets[:3]


def extract_target_from_message(message: str) -> Optional[Dict[str, Any]]:
    """Extract the primary URL or domain from a user message."""
    targets = extract_all_targets_from_message(message)
    return targets[0] if targets else None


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
        "theme_mode": settings.theme_mode if settings else "dark",
        "model": settings.openrouter_model if settings else "openai/gpt-4o-mini",
        "has_openrouter_key": bool(settings and settings.openrouter_api_key_encrypted),
    }


def _safe_eval_math(expr: str) -> Optional[float]:
    """Safely evaluate basic arithmetic expressions (+, -, *, /, **, %)."""
    ops = {
        ast.Add: operator.add,
        ast.Sub: operator.sub,
        ast.Mult: operator.mul,
        ast.Div: operator.truediv,
        ast.Pow: operator.pow,
        ast.Mod: operator.mod,
        ast.USub: operator.neg,
    }

    def _eval(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return float(node.value)
        if isinstance(node, ast.BinOp) and type(node.op) in ops:
            right = _eval(node.right)
            if isinstance(node.op, ast.Pow) and abs(right) > 100:
                raise ValueError("Exponent too large")
            return ops[type(node.op)](_eval(node.left), right)
        if isinstance(node, ast.UnaryOp) and type(node.op) in ops:
            return ops[type(node.op)](_eval(node.operand))
        raise ValueError("Unsupported expression")

    tree = ast.parse(expr.strip(), mode="eval")
    return _eval(tree.body)


def execute_chat_task(user_message: str, db: Session) -> Optional[Dict[str, Any]]:
    """
    Detect and execute real workspace tasks or utility calculations requested in chat:
      - Theme switching & font size updates (returns client_action='refresh_theme')
      - Detection threshold tuning (entropy, burst, beaconing)
      - Navigation to website pages (returns client_action='navigate')
      - Querying live ScanHistory records & top threats
      - Triggering a live demo/sample scan
      - Base64/Hex decode/encode, Shannon entropy check, and arithmetic calculation
    Returns dict {reply, client_action?, demo_target?} or None if message is regular Q&A.
    """
    q = user_message.strip()
    ql = q.lower()

    # 1. Theme & Appearance Control
    if any(w in ql for w in ("theme", "mode", "color", "font size", "text size", "dark", "light", "midnight", "cyber green", "high contrast")):
        settings = db.query(UserSettings).filter(UserSettings.id == 1).first()
        if settings and any(act in ql for act in ("switch", "change", "set", "enable", "turn on", "make", "apply", "use")):
            changes: List[str] = []
            if "light" in ql:
                settings.theme_mode = "light"
                changes.append("Theme mode → **Light**")
            elif "dark" in ql:
                settings.theme_mode = "dark"
                changes.append("Theme mode → **Dark**")
            elif "system" in ql:
                settings.theme_mode = "system"
                changes.append("Theme mode → **System Preference**")

            if "midnight" in ql or "blue" in ql:
                settings.theme_mode = "dark"
                settings.background_color = "#0f172a"
                settings.primary_color = "#38bdf8"
                settings.accent_color = "#818cf8"
                changes.append("Preset → **Midnight Blue**")
            elif "cyber green" in ql or "green" in ql or "default theme" in ql:
                settings.theme_mode = "dark"
                settings.background_color = "#0a0a0a"
                settings.primary_color = "#10b981"
                settings.accent_color = "#3b82f6"
                changes.append("Preset → **Cyber Green**")
            elif "high contrast" in ql or "contrast" in ql:
                settings.theme_mode = "dark"
                settings.background_color = "#000000"
                settings.primary_color = "#00ff88"
                settings.accent_color = "#00cfff"
                changes.append("Preset → **High Contrast**")

            if "large" in ql or "bigger" in ql:
                settings.font_size = "lg"
                changes.append("Font size → **Large**")
            elif "small" in ql or "smaller" in ql:
                settings.font_size = "sm"
                changes.append("Font size → **Small**")
            elif "medium" in ql or "normal" in ql:
                settings.font_size = "md"
                changes.append("Font size → **Medium**")

            if changes:
                db.commit()
                return {
                    "reply": (
                        "Done! I updated your **DNS Shield Appearance Settings** and applied them live:\n\n"
                        + "\n".join(f"- {c}" for c in changes)
                        + "\n\nLet me know if you want to switch back or customize anything else."
                    ),
                    "client_action": {"type": "refresh_theme"},
                }

    # 2. Detection Threshold Tuning
    if "threshold" in ql or ("reset" in ql and any(w in ql for w in ("detection", "entropy", "burst", "beacon"))):
        settings = db.query(UserSettings).filter(UserSettings.id == 1).first()
        if settings:
            if "reset" in ql:
                settings.entropy_threshold = 3.5
                settings.burst_threshold = 50.0
                settings.beaconing_threshold = 0.1
                db.commit()
                return {
                    "reply": (
                        "I've reset all **CY-04 detection thresholds** back to recommended defaults:\n\n"
                        "- **Entropy Threshold:** `3.5` bits\n"
                        "- **Burst Rate Threshold:** `50.0` qpm\n"
                        "- **Beaconing Variance Threshold:** `0.1`s"
                    ),
                    "client_action": None,
                }
            num_match = re.search(r"(\d+(?:\.\d+)?)", ql)
            if num_match and any(act in ql for act in ("set", "change", "update", "make")):
                val = float(num_match.group(1))
                updated: Optional[str] = None
                if "entropy" in ql and 0.5 <= val <= 8.0:
                    settings.entropy_threshold = val
                    updated = f"**Entropy Threshold** updated to `{val}` bits"
                elif "burst" in ql and 1.0 <= val <= 10000.0:
                    settings.burst_threshold = val
                    updated = f"**Burst Rate Threshold** updated to `{val}` qpm"
                elif "beacon" in ql and 0.001 <= val <= 60.0:
                    settings.beaconing_threshold = val
                    updated = f"**Beaconing Variance Threshold** updated to `{val}`s"
                if updated:
                    db.commit()
                    return {
                        "reply": f"Done — {updated}. All future scans and URL checks will use this new threshold.",
                        "client_action": None,
                    }

    # 3. Navigation Tasks
    nav_triggers = ("open ", "go to ", "navigate to ", "take me to ", "show me the ")
    if any(ql.startswith(t) or f" {t}" in f" {ql}" for t in nav_triggers):
        route_map = [
            (("dashboard", "home"), "/", "Dashboard"),
            (("analyze", "scanner", "csv", "pcap"), "/analyze", "Analyze"),
            (("history", "audit", "report", "logs"), "/history", "Scan History"),
            (("setting", "preferences", "config"), "/settings", "Settings"),
            (("full chat", "chat page"), "/chat", "AI Chat Workspace"),
        ]
        for keywords, path, label in route_map:
            if any(k in ql for k in keywords):
                return {
                    "reply": f"Opening the **{label}** page (`{path}`) for you now.",
                    "client_action": {"type": "navigate", "path": path},
                }

    # 4. Live Scan History / Threat Summary Task
    history_phrases = (
        "recent scan", "last scan", "scan history", "recent threat", "flagged domain",
        "flagged threat", "top offending", "my scans", "how many scans", "summarize dashboard",
        "show threats", "show flagged",
    )
    if any(p in ql for p in history_phrases):
        total = db.query(ScanHistory).count()
        flagged = db.query(ScanHistory).filter(ScanHistory.is_tunneling == True).count()
        recent_rows = (
            db.query(ScanHistory)
            .order_by(ScanHistory.created_at.desc())
            .limit(8)
            .all()
        )
        if not recent_rows:
            return {
                "reply": (
                    "Your scan history is currently empty (`0` scans recorded). "
                    "You can paste any URL right here (for example `https://aGVsbG93b3JsZHRlc3RkYXRh.evil-tunnel.net`) "
                    "or say **\"run a test scan\"** to populate your first detection!"
                ),
                "client_action": None,
            }
        lines = [
            "### Live Scan History & Threat Summary\n",
            f"- **Total Scans:** `{total}` · **Flagged as Tunneling:** `{flagged}`\n",
            "| Status | Target / Query | Source | Risk Score | Time (UTC) |",
            "|---|---|---|---|---|",
        ]
        for r in recent_rows:
            status = "FLAGGED" if r.is_tunneling else "CLEAN"
            score = f"{r.risk_score:.0f}/100" if r.risk_score is not None else "—"
            ts = r.created_at.strftime("%Y-%m-%d %H:%M") if r.created_at else "—"
            ref = (r.input_ref or "—").replace("|", "\\|")
            lines.append(f"| **{status}** | `{ref}` | {r.source_type} | `{score}` | {ts} |")
        lines.append("\nAsk me about any of these domains, or say **\"open history\"** to export an HTML report.")
        return {"reply": "\n".join(lines), "client_action": None}

    # 5. Demo / Test Scan Task
    if any(p in ql for p in ("run a test scan", "test scan", "demo scan", "test a malicious", "test suspicious")):
        return {
            "reply": "",
            "demo_target": {
                "raw_input": "https://aGVsbG93b3JsZHRlc3RkYXRh.evil-tunnel.net",
                "is_url": True,
                "scheme": "https",
                "domain": "agvsbg93b3jszhrlc3rkyxrh.evil-tunnel.net",
                "port": None,
                "path": "/",
                "query": "",
            },
        }

    # 6. Utility Tasks: Base64 Decode/Encode, Shannon Entropy, Arithmetic
    b64_dec = re.match(r"^(?:decode|base64\s+decode)\s+([A-Za-z0-9+/=_-]{4,})$", q, re.IGNORECASE)
    if b64_dec:
        token = b64_dec.group(1)
        try:
            padded = token + "=" * (-len(token) % 4)
            decoded_bytes = base64.b64decode(padded, validate=False)
            decoded_text = decoded_bytes.decode("utf-8", errors="replace")
            return {
                "reply": (
                    f"### Base64 Decode Result\n"
                    f"- **Input:** `{token}`\n"
                    f"- **Decoded Output:** `{decoded_text}`\n"
                    f"- **Shannon Entropy:** `{shannon_entropy(token):.3f}` bits"
                ),
                "client_action": None,
            }
        except Exception as e:
            return {"reply": f"Could not decode `{token}` as Base64 ({e}).", "client_action": None}

    b64_enc = re.match(r"^(?:encode|base64\s+encode)\s+(.+)$", q, re.IGNORECASE)
    if b64_enc:
        raw = b64_enc.group(1).strip()
        encoded = base64.b64encode(raw.encode("utf-8")).decode("ascii")
        return {
            "reply": (
                f"### Base64 Encode Result\n"
                f"- **Input:** `{raw}`\n"
                f"- **Base64 Output:** `{encoded}`\n"
                f"- **Encoded Entropy:** `{shannon_entropy(encoded):.3f}` bits"
            ),
            "client_action": None,
        }

    ent_match = re.match(r"^(?:calculate\s+|check\s+|what is the\s+)?entropy\s+(?:of\s+)?[`'\"]?([^\s`'\"]+)[`'\"]?$", q, re.IGNORECASE)
    if ent_match:
        sample = ent_match.group(1)
        ent = shannon_entropy(sample)
        note = "High randomness (typical of encoded/tunneling labels)" if ent > 3.5 else "Moderate/low randomness (typical of normal text)"
        return {
            "reply": (
                f"### Shannon Entropy Analysis\n"
                f"- **Input:** `{sample}` (`{len(sample)}` chars)\n"
                f"- **Shannon Entropy:** `{ent:.3f}` bits\n"
                f"- **Assessment:** {note}"
            ),
            "client_action": None,
        }

    math_match = re.match(r"^(?:calculate|compute|eval|what is|what's)\s+([0-9\.\+\-\*/\(\)\s\^%]+)\??$", ql)
    if math_match:
        expr = math_match.group(1).replace("^", "**")
        try:
            res = _safe_eval_math(expr)
            if res is not None:
                display = int(res) if res.is_integer() else round(res, 6)
                return {
                    "reply": f"`{math_match.group(1).strip()}` = **{display}**",
                    "client_action": None,
                }
        except Exception:
            pass

    return None


def build_scan_metadata(
    scan_data: Optional[Dict[str, Any]] = None,
    research_results: Optional[List[Dict[str, str]]] = None,
    engine_mode: str = "builtin_research",
    client_action: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    """Serialize structured card metadata & optional client actions for the frontend chat UI."""
    if not scan_data and not research_results and not client_action:
        return None

    payload: Dict[str, Any] = {"engine_mode": engine_mode}
    if client_action:
        payload["client_action"] = client_action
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
    """Generate rich, tailored documentation about DNS Shield."""
    t = platform_ctx["thresholds"]
    page = platform_ctx.get("page_context", "/")
    sections: List[str] = [
        "## How DNS Shield Works\n",
        (
            "**DNS Shield** detects covert **DNS Tunneling**, **Data Exfiltration**, and **C2 Beaconing** "
            "by combining Machine Learning (XGBoost + SHAP), CY-04 traffic heuristics, live DNS/WHOIS/HTTP intelligence, "
            "and this interactive AI Assistant."
        ),
        "\n### Website Pages & Capabilities",
        "| Page | Route | Key Features |",
        "|---|---|---|",
        "| **Dashboard** | `/` | Real-time threat counters, 14-day risk timeline, traffic pie chart, top offending domains, and recent alerts. |",
        "| **Analyze** | `/analyze` | Inspect **Single Queries**, **Batch CSV Logs**, or **Wireshark `.pcap`/`.pcapng`** captures with SHAP breakdowns. |",
        "| **AI Chat & Box** | `/chat` & Widget | Paste any URL to scan it, ask platform or general questions, or ask me to switch themes, change thresholds, or inspect history. |",
        "| **History** | `/history` | Searchable audit table of all scans with **Export Report (HTML)** executive reporting. |",
        "| **Settings** | `/settings` | Theme customization, font scaling, OpenRouter optional LLM integration, and CY-04 thresholds. |",
        "\n### Your Current Workspace Status",
        f"- **Active Page:** `{page}` · **Theme:** `{platform_ctx.get('theme_mode', 'dark')}`",
        f"- **Scans Logged:** `{platform_ctx['total_scans']}` total (`{platform_ctx['flagged_count']}` flagged as tunneling)",
        f"- **Active Thresholds:** Entropy `{t['entropy_threshold']}` bits · Burst `{t['burst_threshold']}` qpm · Beaconing `{t['beaconing_threshold']}s`",
        "\nTry asking me to **\"switch to midnight blue\"**, **\"show recent threats\"**, or paste any **URL** to run a live scan!",
    ]
    return "\n".join(sections)


def _format_url_scan_report(scan_data: Dict[str, Any]) -> str:
    """Format a comprehensive, human-friendly security dossier for a scanned URL/domain."""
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
        f"## Scan Report: `{raw_input}`\n",
        f"I scanned **`{domain}`** across our ML classifier, live DNS, WHOIS, HTTP/TLS endpoint probe, and web reputation sources. "
        f"Overall verdict: **{verdict} Risk (`{risk}/100`)** — ML tunneling confidence is **`{ml.get('confidence', 0)*100:.1f}%`**.\n",
        f"> {ml.get('evidence_text', '')}\n",
        "### 1. Lexical & Entropy Signals",
        "| Metric | Observed | Normal Baseline |",
        "|---|---|---|",
        f"| **Shannon Entropy** | `{feats.get('entropy', 0):.3f}` bits | `1.5–2.8` normal · `>3.5` encoded/random |",
        f"| **Subdomain Entropy** | `{feats.get('subdomain_entropy', 0):.3f}` bits | Measures leftmost subdomain randomness |",
        f"| **Length / Labels** | `{feats.get('query_length', 0)}` chars · `{feats.get('label_count', 0)}` labels | Max label: `{feats.get('max_label_length', 0)}` chars |",
        f"| **Encoding Pattern** | `{'Base64/32/Hex Detected' if feats.get('contains_base64_pattern') else 'None'}` | Tunneling payload indicator |",
    ]

    top_feats = ml.get("feature_contributions", [])
    if top_feats:
        lines.append("\n### 2. Top Driving Features")
        for f in top_feats[:5]:
            direction = "pushes risk up" if f["impact"] > 0 else "lowers risk"
            lines.append(f"- **`{f['feature']}`** = `{f['value']:.3f}` (impact `{f['impact']:+.3f}` — {direction})")

    lines.append("\n### 3. URL Structure Findings")
    for sig in signals:
        icon = "🔴" if sig["severity"] == "high" else ("🟠" if sig["severity"] == "medium" else ("🔵" if sig["severity"] == "low" else "🟢"))
        lines.append(f"- {icon} **{sig['label']}**: {sig['detail']}")

    lines.append("\n### 4. Live DNS & WHOIS")
    if dns_records:
        lines.append("| Type | Value |")
        lines.append("|---|---|")
        for r in dns_records[:12]:
            val = str(r["value"]).replace("|", "\\|")
            lines.append(f"| `{r['record_type']}` | `{val}` |")
    else:
        lines.append("- No live DNS records resolved (`NXDOMAIN` or unreachable).")

    lines.append(
        f"- **WHOIS:** Registrar `{whois.get('registrar') or 'Unavailable'}` · "
        f"Created `{whois.get('creation_date') or 'Unknown'}`"
        + (f" (`{whois['age_days']} days` old)" if whois.get("age_days") is not None else "")
    )

    lines.append("\n### 5. Live HTTP / TLS Probe")
    if http.get("reachable"):
        sec = http.get("security_headers", {})
        lines.append(
            f"- **Status:** `{http.get('status_code')}` over `{'HTTPS' if http.get('uses_https') else 'HTTP'}` · Final URL: `{http.get('final_url')}`"
        )
        if http.get("title"):
            lines.append(f"- **Page Title:** {http['title']}")
        if http.get("description"):
            lines.append(f"- **Description:** {http['description']}")
        lines.append(
            f"- **Security Headers:** HSTS=`{'Yes' if sec.get('strict_transport_security') else 'No'}` · "
            f"CSP=`{'Yes' if sec.get('content_security_policy') else 'No'}` · "
            f"X-Frame-Options=`{sec.get('x_frame_options') or 'Missing'}`"
        )
    else:
        lines.append(f"- Endpoint did not respond over HTTP/HTTPS ({http.get('skipped_reason') or http.get('error') or 'Unreachable'}).")

    if web_results or scan_data.get("web_summary"):
        lines.append("\n### 6. Web Reputation Findings")
        if scan_data.get("web_summary"):
            lines.append(f"- {scan_data['web_summary']}")
        for wr in web_results[:3]:
            lines.append(f"- [{wr['title']}]({wr['url']}) *({wr['source']})*: {wr['snippet'][:260]}")

    lines.append("\nYou can ask follow-up questions like **\"why was it flagged?\"**, **\"how do I block it?\"**, or **\"decode the subdomain\"**.")
    return "\n".join(lines)


def _format_multi_scan_comparison(scans: List[Dict[str, Any]]) -> str:
    """Format side-by-side comparison when the user provides multiple URLs/domains."""
    lines = [
        "## Multi-Target Security Comparison\n",
        "| Target | Verdict | Risk Score | ML Tunneling | Entropy | HTTP Status |",
        "|---|---|---|---|---|---|",
    ]
    for s in scans:
        ml = s["ml_result"]
        ent = ml.get("raw_features", {}).get("entropy", 0.0)
        http = s["http_info"]
        http_lbl = f"`{http.get('status_code')}`" if http.get("reachable") else "Unreachable"
        lines.append(
            f"| `{s['domain']}` | **{s['verdict']}** | `{s['combined_risk_score']}/100` | "
            f"`{'Yes' if ml.get('is_tunneling') else 'No'}` ({ml.get('confidence', 0)*100:.0f}%) | `{ent:.2f}` | {http_lbl} |"
        )
    lines.append("\n---\n")
    lines.append(_format_url_scan_report(scans[0]))
    return "\n".join(lines)


def _built_in_cyber_topic(query_lower: str) -> Optional[str]:
    """Natural, detailed built-in technical answers for core security & networking topics."""
    if any(k in query_lower for k in ("iodine", "dnscat", "dns2tcp", "tunneling tool", "how dns tunneling work", "what is dns tunneling")):
        return (
            "### How DNS Tunneling Works (and How Attackers Abuse It)\n"
            "Because firewalls almost always leave **Port 53 (DNS)** open so users can browse the web, attackers hide stolen data and remote commands inside normal-looking DNS traffic:\n\n"
            "1. **Data Encoding (Upstream):** Sensitive data is chunked, encoded in **Base64, Base32, or Hex**, and placed in subdomains like `aGVsbG8gd29ybGQ.c2.attacker.com`.\n"
            "2. **Recursive Relay:** Your local DNS resolver forwards the uncached query out to the attacker's authoritative nameserver.\n"
            "3. **Command Responses (Downstream):** The attacker replies using large **`TXT`**, **`NULL`**, or **`CNAME`** records with near-zero **TTL (`0–10s`)**.\n\n"
            "**Common Tools:** `iodine` (IPv4-over-DNS), `dnscat2` (encrypted C2), `dns2tcp` (TCP proxy), and custom APT low-and-slow beacons."
        )
    if any(k in query_lower for k in ("entropy", "shannon", "shap", "xgboost", "machine learning", "ml model")):
        return (
            "### Shannon Entropy, XGBoost & SHAP Explained Simply\n"
            "- **Shannon Entropy (`H = -sum(p * log2(p))`):** Measures character unpredictability. Normal words like `google` or `mail` score around `1.5–2.8` bits, whereas Base64/encrypted tunneling strings jump above `3.5–4.5` bits.\n"
            "- **XGBoost Classifier:** Evaluates 23 features simultaneously (entropy, n-gram entropy, subdomain depth, digit ratio, Base64 patterns, TTL, and query types) to predict tunneling probability.\n"
            "- **SHAP Values:** Break down each prediction transparently so you can see exactly *which* features increased or lowered the risk score."
        )
    if any(k in query_lower for k in ("prevent", "mitigate", "mitigation", "block", "defend", "protect", "fix")):
        return (
            "### Practical Ways to Block & Mitigate DNS Tunneling\n"
            "1. **Enforce Internal DNS Resolvers:** Block direct outbound Port 53 (`UDP/TCP`) from workstations and restrict unauthorized DNS-over-HTTPS (DoH) endpoints.\n"
            "2. **Monitor `TXT` / `NULL` & `NXDOMAIN` Spikes:** Legitimate clients rarely send sustained `TXT`/`NULL` bursts or hundreds of unique uncached subdomains.\n"
            "3. **Sinkhole High-Risk Domains (RPZ):** Block newly registered domains (`age < 30 days`) and domains triggering entropy `> 3.5` + beaconing regularity.\n"
            "4. **Inspect Endpoint Processes:** Correlate suspicious DNS queries with the local process initiating them (`powershell`, `iodine`, unknown binaries)."
        )
    if any(k in query_lower for k in ("what is dns", "how does dns work", "dns record", "txt record", "nxdomain", "ttl")):
        return (
            "### How DNS Works & Key Record Types\n"
            "**DNS (Domain Name System)** translates human-readable names like `github.com` into IP addresses (`A` for IPv4, `AAAA` for IPv6).\n\n"
            "- **`A` / `AAAA`:** Maps domain names to IPv4 / IPv6 addresses.\n"
            "- **`CNAME`:** Alias pointing one domain name to another canonical domain.\n"
            "- **`MX`:** Mail exchange servers handling email for the domain.\n"
            "- **`NS`:** Authoritative nameservers responsible for the domain's DNS zone.\n"
            "- **`TXT`:** Arbitrary text records (SPF/DKIM verification — often abused in DNS tunneling!).\n"
            "- **`TTL` (Time to Live):** How many seconds resolvers cache the answer; `0–10s` prevents caching.\n"
            "- **`NXDOMAIN`:** Response meaning the queried domain does not exist (often spikes during DGA or scanning)."
        )
    if any(k in query_lower for k in ("phishing", "https", "tls", "ssl", "firewall", "vpn", "c2", "command and control", "dga")):
        return (
            "### Network & Web Security Concepts\n"
            "- **HTTPS / TLS:** Encrypts traffic between browser and server and verifies identity via certificates, preventing eavesdropping and tampering.\n"
            "- **C2 (Command & Control):** Infrastructure attackers use to send instructions to compromised machines; DNS tunneling is a stealthy C2 transport.\n"
            "- **DGA (Domain Generation Algorithms):** Malware generates hundreds of pseudo-random domains daily to evade static blocklists, causing `NXDOMAIN` bursts.\n"
            "- **Phishing Signals:** Look for lookalike domains (`xn--` punycode), newly registered domains, missing HTTPS/HSTS, or deceptive subdomains."
        )
    return None


def _get_last_scan_from_history(history: Optional[List[Dict[str, Any]]]) -> Optional[Dict[str, Any]]:
    """Find the most recent scan metadata in the conversation for follow-up questions."""
    if not history:
        return None
    for msg in reversed(history):
        meta_raw = msg.get("metadata_json")
        if msg.get("role") == "assistant" and meta_raw:
            try:
                parsed = json.loads(meta_raw)
                if parsed.get("scan"):
                    return parsed["scan"]
            except Exception:
                continue
    return None


def _handle_conversational_and_followups(
    user_message: str,
    history: Optional[List[Dict[str, Any]]],
    platform_ctx: Dict[str, Any],
) -> Optional[str]:
    """Handle natural greetings, social chatter, and context-aware follow-up questions."""
    ql = user_message.lower().strip().rstrip("!.?")

    # Greetings & conversational openers
    if ql in {"hi", "hello", "hey", "hii", "helo", "yo", "good morning", "good afternoon", "good evening"}:
        return (
            "Hey! I'm **DNS Shield AI** — ready whenever you are.\n\n"
            "You can chat with me naturally, paste **any URL or domain** for a full security scan, "
            "ask me to **perform tasks** (like switching themes, checking recent threats, or adjusting thresholds), "
            "or ask any question about cybersecurity, tech, or how this site works. What would you like to explore?"
        )

    if any(p in ql for p in ("how are you", "how r u", "how's it going", "whats up", "what's up")):
        return (
            f"Doing great and keeping an eye on your DNS telemetry! Right now you have **{platform_ctx.get('total_scans', 0)}** "
            f"scans logged (`{platform_ctx.get('flagged_count', 0)}` flagged).\n\n"
            "How can I help you today? Paste a URL to scan, ask a question, or give me a task!"
        )

    if any(p in ql for p in ("who are you", "what are you", "your name", "what can you do", "help")):
        return (
            "I'm **DNS Shield AI**, your built-in threat intelligence assistant and website guide. Here's what we can do together right now:\n\n"
            "- **Scan any URL or domain:** Paste a link like `https://example.com` and I'll inspect its ML tunneling score, Shannon entropy, live DNS records, WHOIS age, HTTP/TLS headers, and web reputation.\n"
            "- **Perform tasks on the website:** Tell me *\"switch to midnight blue\"*, *\"open analyze page\"*, *\"set entropy threshold to 3.8\"*, *\"show recent threats\"*, or *\"decode base64 aGVsbG8=\"*.\n"
            "- **Answer & research any question:** Ask about DNS tunneling, cybersecurity concepts, how this platform works, or any general topic!"
        )

    if ql in {"thanks", "thank you", "thx", "ty", "cool", "awesome", "great", "nice", "ok", "okay"}:
        return "Anytime! Let me know if you want to scan another URL, inspect your scan history, or ask another question."

    if ql in {"bye", "goodbye", "see you"}:
        return "Take care! Your DNS Shield assistant is always right here in the corner whenever you need a scan or quick answer."

    # Context-aware follow-up on the most recently scanned domain
    last_scan = _get_last_scan_from_history(history)
    if last_scan:
        followup_triggers = (
            "why was it flagged", "why did it flag", "why is it", "explain more", "tell me more",
            "more details", "what does that mean", "is it safe", "should i block", "how to block",
            "summarize", "dns records", "whois", "risk score", "elaborate",
        )
        if any(t in ql for t in followup_triggers):
            domain = last_scan.get("domain", "that domain")
            verdict = last_scan.get("verdict", "Unknown")
            score = last_scan.get("risk_score", 0)
            ent = last_scan.get("raw_features", {}).get("entropy", 0)
            b64 = last_scan.get("raw_features", {}).get("contains_base64_pattern", False)
            top = last_scan.get("top_features", [])
            dns_list = last_scan.get("dns_records", [])
            whois = last_scan.get("whois", {})

            parts = [f"### Follow-up on `{domain}` (`{verdict} Risk`, `{score}/100`)\n"]
            if "safe" in ql or "block" in ql:
                if verdict == "High":
                    parts.append(
                        f"**No — `{domain}` looks high-risk and should be blocked/investigated.** "
                        "Block it at your DNS resolver (RPZ/firewall) and check which internal host issued queries to it."
                    )
                elif verdict == "Medium":
                    parts.append(
                        f"**Treat `{domain}` with caution.** It has moderate anomalies (score `{score}/100`). "
                        "Confirm whether it belongs to a known SaaS/CDN or verification token before allowing it."
                    )
                else:
                    parts.append(
                        f"**`{domain}` appears low-risk (`{score}/100`)** with normal entropy (`{ent}`) and no tunneling signatures."
                    )
            else:
                parts.append(
                    f"- **Why it scored `{score}/100`:** {last_scan.get('evidence_text', '')}\n"
                    f"- **Entropy & Encoding:** Shannon entropy is `{ent}` bits; Base64/Hex pattern: `{'Yes' if b64 else 'No'}`.\n"
                    f"- **DNS & WHOIS:** `{len(dns_list)}` DNS records resolved; Registrar `{whois.get('registrar') or 'Unavailable'}`"
                    + (f" (`{whois['age_days']} days` old)." if whois.get("age_days") is not None else ".")
                )
                if top:
                    drivers = ", ".join(f"`{f['feature']}` ({f['impact']:+.2f})" for f in top[:3])
                    parts.append(f"- **Primary ML Drivers:** {drivers}")
            return "\n".join(parts)

    return None


def build_local_unlimited_response(
    user_message: str,
    scan_data: Optional[Dict[str, Any]],
    research_data: Optional[Dict[str, Any]],
    platform_ctx: Dict[str, Any],
    history: Optional[List[Dict[str, Any]]] = None,
    multi_scans: Optional[List[Dict[str, Any]]] = None,
) -> str:
    """
    Generate a realistic, conversational, thorough Markdown response without requiring
    any external LLM API key — combining live scans, conversation memory,
    platform expertise, and multi-source web research.
    """
    q_lower = user_message.lower().strip()

    # 1. Multi-URL comparison or Single URL Scan
    if multi_scans and len(multi_scans) > 1:
        return _format_multi_scan_comparison(multi_scans)
    if scan_data:
        return _format_url_scan_report(scan_data)

    # 2. Conversational greetings / small-talk / follow-ups on last scan
    conv_reply = _handle_conversational_and_followups(user_message, history, platform_ctx)
    if conv_reply:
        return conv_reply

    # 3. Platform / Website Questions
    platform_keywords = (
        "this website", "this site", "this platform", "dns shield", "how does it work",
        "how it works", "features", "feature", "dashboard", "analyze page", "history page",
        "settings page", "pcap", "csv", "cy-04", "explain page", "current page",
    )
    if any(k in q_lower for k in platform_keywords):
        base = _format_platform_guide(q_lower, platform_ctx)
        cyber_extra = _built_in_cyber_topic(q_lower)
        return f"{base}\n\n---\n\n{cyber_extra}" if cyber_extra else base

    # 4. General Knowledge + Cybersecurity + Live Web Research Synthesis
    cyber_section = _built_in_cyber_topic(q_lower)
    instant = (research_data or {}).get("instant_summary", "")
    results = (research_data or {}).get("results", [])

    parts: List[str] = []

    if cyber_section:
        parts.append(cyber_section)

    if instant:
        if not cyber_section:
            parts.append(f"### {user_message.strip().rstrip('?')}\n")
        parts.append(instant)

    if results:
        if not parts:
            # Synthesize the primary Wikipedia/web answer cleanly as conversational prose
            primary = results[0]
            parts.append(f"### {primary['title']}\n")
            parts.append(primary["snippet"])
            if len(results) > 1:
                parts.append("\n### Additional Details & Sources")
                for item in results[1:5]:
                    parts.append(f"- **[{item['title']}]({item['url']})** *({item['source']})*: {item['snippet'][:280]}")
            else:
                parts.append(f"\n*Source: [{primary['title']}]({primary['url']}) ({primary['source']})*")
        else:
            parts.append("\n### Related Research & References")
            for item in results[:4]:
                parts.append(f"- **[{item['title']}]({item['url']})** *({item['source']})*: {item['snippet'][:240]}")

    if parts:
        return "\n\n".join(parts)

    # 5. Friendly natural fallback when no search snippet returned
    return (
        f"I looked into **\"{user_message.strip()}\"**, and here is how I can help best:\n\n"
        "- If you're asking about a specific **concept or technology**, try phrasing it with the core topic name (e.g., *\"explain DNSSEC\"*, *\"what is zero trust architecture?\"*, or *\"difference between TCP and UDP\"*) so I can pull detailed references.\n"
        "- If you want me to **check a website or link**, paste the full domain or URL and I'll run a complete ML + DNS + WHOIS + HTTP scan.\n"
        "- Or ask me to **perform a task** right here — like switching the site theme, showing recent flagged threats, decoding Base64, or opening another page."
    )
