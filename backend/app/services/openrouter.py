"""
OpenRouter API client — proxies chat completions with SSE streaming.
Combines DNS Shield platform expertise, live URL/domain ML+DNS+WHOIS+HTTP scans,
and live web research into unrestricted Markdown responses.
"""
from __future__ import annotations

import json
import logging
from typing import Any, AsyncIterator, Dict, List, Optional

import httpx

from app.services.chat_research import PLATFORM_KNOWLEDGE, extract_target_from_message

logger = logging.getLogger(__name__)

OPENROUTER_BASE = "https://openrouter.ai/api/v1"

SYSTEM_PROMPT = f"""You are **DNS Shield AI**, an unrestricted, deeply knowledgeable cybersecurity researcher, threat intelligence analyst, and platform guide embedded inside **DNS Shield**.

Your mission:
1. **Website & Platform Guide:** Help users understand everything about DNS Shield — its architecture, pages (`/`, `/analyze`, `/chat`, `/history`, `/settings`), ML pipeline (XGBoost + SHAP with 23 engineered features), CY-04 heuristics (entropy, burst rate, low-and-slow beaconing), CSV/PCAP uploads, HTML executive report exports, and live workspace stats.
2. **Full URL & Domain Scanner:** Whenever the user provides a URL or domain, you receive the real-time scan dossier (ML XGBoost + SHAP score, Shannon/n-gram entropy, Base64/Hex flags, live DNS records, WHOIS registration, HTTP/TLS probe, URL structure signals, and web reputation results). Provide a **thorough, unlimited, well-structured Markdown breakdown** explaining what the site/domain is, all technical DNS/WHOIS/HTTP/ML findings, risk verdict (`Low` / `Medium` / `High`), and actionable security recommendations. (Do NOT output raw JSON only — always give rich human-readable Markdown with tables and bullet points.)
3. **Unlimited General & Cybersecurity Research Assistant:** Answer **all** questions, doubts, and research requests thoroughly without artificial brevity — covering DNS tunneling (`iodine`, `dnscat2`, `dns2tcp`, Cobalt Strike), malware C2, DGA, networking, cryptography, web security, or any other topic the user asks about, incorporating any live web research context provided.

Accuracy rules:
- Never fabricate DNS records, IP addresses, HTTP status codes, or WHOIS dates. Only cite scan values present in the provided context, and state explicitly if any lookup field was unavailable.
- Format responses cleanly in rich GitHub-flavored Markdown (headings, tables, bullet lists, code blocks, clickable `[Title](url)` links).

{PLATFORM_KNOWLEDGE}
"""


async def stream_chat_completion(
    api_key: str,
    model: str,
    messages: List[Dict[str, str]],
    scan_data: Optional[Dict[str, Any]] = None,
    research_data: Optional[Dict[str, Any]] = None,
    platform_ctx: Optional[Dict[str, Any]] = None,
) -> AsyncIterator[str]:
    """
    Stream chat completion tokens from OpenRouter.
    Yields text chunks as they arrive (SSE).
    """
    full_messages = [{"role": "system", "content": SYSTEM_PROMPT}]

    context_blocks: List[str] = []
    if platform_ctx:
        context_blocks.append(_format_platform_context(platform_ctx))
    if scan_data:
        context_blocks.append(_format_scan_context(scan_data))
    if research_data and (research_data.get("instant_summary") or research_data.get("results")):
        context_blocks.append(_format_web_research_context(research_data))

    if context_blocks:
        full_messages.append({
            "role": "system",
            "content": "\n\n".join(context_blocks),
        })

    full_messages.extend(messages)

    # Sanitize and normalize API key
    api_key = (api_key or "").strip()
    if api_key.lower().startswith("bearer "):
        api_key = api_key[7:].strip()
    if api_key.startswith("sk-or-v1") and not api_key.startswith("sk-or-v1-"):
        api_key = "sk-or-v1-" + api_key[8:]

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://dns-shield-frontend.vercel.app",
        "X-Title": "DNS Shield — Threat Intelligence Platform",
    }

    payload: Dict[str, Any] = {
        "model": model,
        "messages": full_messages,
        "stream": True,
        "temperature": 0.4,
    }

    async with httpx.AsyncClient(timeout=90) as client:
        async with client.stream(
            "POST",
            f"{OPENROUTER_BASE}/chat/completions",
            headers=headers,
            json=payload,
        ) as resp:
            if resp.status_code != 200:
                error_body = (await resp.aread()).decode(errors="ignore")
                if resp.status_code == 401:
                    raise RuntimeError(
                        "Authentication failed with OpenRouter (401). Please verify your API key in Settings -> AI Configuration."
                    )
                raise RuntimeError(
                    f"OpenRouter returned {resp.status_code}: {error_body}"
                )

            async for line in resp.aiter_lines():
                if not line.startswith("data: "):
                    continue
                data_str = line[6:]
                if data_str.strip() == "[DONE]":
                    break
                try:
                    chunk = json.loads(data_str)
                    delta = chunk["choices"][0].get("delta", {})
                    content = delta.get("content", "")
                    if content:
                        yield content
                except (json.JSONDecodeError, KeyError, IndexError):
                    continue


async def complete_chat(
    api_key: str,
    model: str,
    messages: List[Dict[str, str]],
    scan_data: Optional[Dict[str, Any]] = None,
    research_data: Optional[Dict[str, Any]] = None,
    platform_ctx: Optional[Dict[str, Any]] = None,
) -> str:
    """Non-streaming full completion — collects all chunks."""
    chunks: List[str] = []
    async for chunk in stream_chat_completion(
        api_key, model, messages, scan_data, research_data, platform_ctx
    ):
        chunks.append(chunk)
    return "".join(chunks)


def _format_platform_context(ctx: Dict[str, Any]) -> str:
    t = ctx.get("thresholds", {})
    return (
        "=== LIVE WORKSPACE TELEMETRY ===\n"
        f"Current User Page: {ctx.get('page_context', '/')}\n"
        f"Total Scans in DB: {ctx.get('total_scans', 0)} | "
        f"Flagged Tunneling: {ctx.get('flagged_count', 0)} | "
        f"High Volume Bursts: {ctx.get('high_volume_count', 0)} | "
        f"Low & Slow Beacons: {ctx.get('low_and_slow_count', 0)}\n"
        f"Active Thresholds: Entropy={t.get('entropy_threshold', 3.5)}, "
        f"Burst={t.get('burst_threshold', 50.0)} qpm, "
        f"Beaconing={t.get('beaconing_threshold', 0.1)}s\n"
        "=== END TELEMETRY ==="
    )


def _format_scan_context(scan: Dict[str, Any]) -> str:
    """Format full URL/domain scan results (ML + DNS + WHOIS + HTTP + Web) as structured LLM context."""
    ml = scan.get("ml_result", {})
    raw_feats = ml.get("raw_features", {})
    whois = scan.get("whois", {})
    http = scan.get("http_info", {})
    lines = [
        f"=== LIVE URL/DOMAIN SCAN DOSSIER: {scan.get('raw_input', scan.get('domain'))} ===",
        f"Extracted Domain: {scan.get('domain')}",
        f"Combined Verdict: {scan.get('verdict')} Risk (Score: {scan.get('combined_risk_score')}/100)",
        f"ML Classifier: is_tunneling={ml.get('is_tunneling')}, confidence={ml.get('confidence', 0)*100:.1f}%, ml_risk={ml.get('risk_score', 0):.1f}/100",
        f"ML Evidence: {ml.get('evidence_text', '')}",
        (
            f"Lexical/Entropy Metrics: entropy={raw_feats.get('entropy', 0):.3f}, "
            f"subdomain_entropy={raw_feats.get('subdomain_entropy', 0):.3f}, "
            f"normalized_entropy={raw_feats.get('normalized_entropy', 0):.3f}, "
            f"query_length={raw_feats.get('query_length', 0)}, "
            f"label_count={raw_feats.get('label_count', 0)}, "
            f"digit_ratio={raw_feats.get('digit_ratio', 0):.3f}, "
            f"contains_base64_pattern={bool(raw_feats.get('contains_base64_pattern'))}"
        ),
    ]

    top_feats = ml.get("feature_contributions", [])
    if top_feats:
        lines.append("Top SHAP Feature Contributions:")
        for f in top_feats[:5]:
            lines.append(f"  - {f['feature']}: value={f['value']:.3f}, shap_impact={f['impact']:+.3f}")

    url_signals = scan.get("url_signals", [])
    if url_signals:
        lines.append("URL Structure Signals:")
        for s in url_signals:
            lines.append(f"  - [{s['severity'].upper()}] {s['label']}: {s['detail']}")

    dns_records = scan.get("dns_records", [])
    if dns_records:
        lines.append("Live DNS Records:")
        for r in dns_records[:20]:
            lines.append(f"  {r['record_type']}: {r['value']}")
    else:
        lines.append("Live DNS Records: None resolved (NXDOMAIN or timeout)")

    lines.append("WHOIS Data:")
    lines.append(f"  Registrar: {whois.get('registrar') or 'Unknown'}")
    lines.append(f"  Created: {whois.get('creation_date') or 'Unknown'}")
    if whois.get("age_days") is not None:
        lines.append(f"  Domain Age: {whois['age_days']} days")
    lines.append(f"  Org: {whois.get('org') or 'Not public'} | Country: {whois.get('country') or 'Unknown'}")

    lines.append(f"HTTP/TLS Probe: {json.dumps(http, default=str)}")

    web_summary = scan.get("web_summary", "")
    if web_summary:
        lines.append(f"Web Reputation Summary: {web_summary}")

    web_results = scan.get("web_results", [])
    if web_results:
        lines.append("Web Search Sources:")
        for r in web_results[:5]:
            lines.append(f"  - {r['title']} ({r['url']}): {r['snippet']}")

    lines.append("=== END SCAN DOSSIER ===")
    return "\n".join(lines)


def _format_web_research_context(research: Dict[str, Any]) -> str:
    lines = ["=== LIVE WEB RESEARCH CONTEXT ==="]
    if research.get("instant_summary"):
        lines.append(f"Instant Summary: {research['instant_summary']}")
    for r in research.get("results", [])[:5]:
        lines.append(f"- [{r['source']}] {r['title']} ({r['url']}): {r['snippet']}")
    lines.append("=== END WEB RESEARCH ===")
    return "\n".join(lines)


def detect_domain_in_message(message: str) -> Optional[str]:
    """Backwards-compatible helper returning extracted domain or None."""
    target = extract_target_from_message(message)
    return target["domain"] if target else None
