"""
DNS, WHOIS, HTTP/TLS probe, and Web Research service.
Performs A/AAAA/CNAME/MX/TXT/NS/SOA record resolution, WHOIS data extraction,
safe HTTP metadata probing, and multi-source web research.
"""
from __future__ import annotations

import asyncio
import html
import ipaddress
import logging
import re
import socket
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import quote_plus, unquote, urlparse

logger = logging.getLogger(__name__)


async def lookup_dns_records(domain: str) -> List[Dict[str, str]]:
    """Resolve A, AAAA, CNAME, MX, TXT, NS, SOA records for a domain."""
    try:
        import dns.asyncresolver

        resolver = dns.asyncresolver.Resolver()
        resolver.timeout = 4
        resolver.lifetime = 7

        record_types = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA"]
        results: List[Dict[str, str]] = []

        async def _resolve_type(rtype: str) -> List[Dict[str, str]]:
            found: List[Dict[str, str]] = []
            try:
                answer = await resolver.resolve(domain, rtype)
                for rdata in answer:
                    found.append({
                        "record_type": rtype,
                        "value": str(rdata),
                    })
            except Exception:
                pass
            return found

        chunks = await asyncio.gather(*(_resolve_type(rt) for rt in record_types))
        for chunk in chunks:
            results.extend(chunk)
        return results
    except Exception as e:
        logger.warning(f"DNS lookup failed for {domain}: {e}")
        return []


def lookup_whois(domain: str) -> Dict[str, Any]:
    """Perform WHOIS lookup and extract key fields."""
    # Strip subdomains to registered-looking root if full subdomain fails
    def _query(target: str) -> Dict[str, Any]:
        import whois

        w = whois.whois(target)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        expiration_date = getattr(w, "expiration_date", None)
        if isinstance(expiration_date, list):
            expiration_date = expiration_date[0]

        age_days = None
        creation_str = None
        if creation_date:
            if isinstance(creation_date, datetime):
                c_utc = creation_date if creation_date.tzinfo else creation_date.replace(tzinfo=timezone.utc)
                age_days = (datetime.now(tz=timezone.utc) - c_utc).days
                creation_str = creation_date.isoformat()
            else:
                creation_str = str(creation_date)

        exp_str = expiration_date.isoformat() if isinstance(expiration_date, datetime) else (str(expiration_date) if expiration_date else None)
        registrar = w.registrar[0] if isinstance(w.registrar, list) and w.registrar else w.registrar
        name_servers = getattr(w, "name_servers", None)
        if isinstance(name_servers, set):
            name_servers = sorted(list(name_servers))
        elif isinstance(name_servers, list):
            name_servers = [str(ns) for ns in name_servers[:6]]

        return {
            "registrar": registrar,
            "creation_date": creation_str,
            "expiration_date": exp_str,
            "age_days": age_days,
            "org": w.org,
            "country": w.country,
            "name_servers": name_servers,
        }

    try:
        res = _query(domain)
        if not res.get("registrar") and not res.get("creation_date") and domain.count(".") >= 2:
            parts = domain.split(".")
            root_candidate = ".".join(parts[-2:])
            root_res = _query(root_candidate)
            if root_res.get("registrar") or root_res.get("creation_date"):
                root_res["queried_domain"] = root_candidate
                return root_res
        return res
    except Exception as e:
        logger.warning(f"WHOIS lookup failed for {domain}: {e}")
        return {
            "registrar": None,
            "creation_date": None,
            "expiration_date": None,
            "age_days": None,
            "org": None,
            "country": None,
            "name_servers": None,
        }


def _is_public_host(hostname: str) -> bool:
    """Ensure hostname does not resolve to private, loopback, or reserved IPs (SSRF guard)."""
    try:
        infos = socket.getaddrinfo(hostname, None)
        if not infos:
            return False
        for info in infos:
            ip_str = info[4][0]
            ip_obj = ipaddress.ip_address(ip_str)
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_unspecified
            ):
                return False
        return True
    except Exception:
        return False


async def probe_http_metadata(url_or_domain: str, domain: str) -> Dict[str, Any]:
    """
    Safely probe an external HTTP/HTTPS URL or domain for status, title,
    meta description, redirects, and security headers.
    """
    loop = asyncio.get_event_loop()
    is_public = await loop.run_in_executor(None, _is_public_host, domain)
    if not is_public:
        return {
            "reachable": False,
            "skipped_reason": "Host does not resolve to a public IP address (private/loopback or unresolved).",
        }

    if url_or_domain.startswith(("http://", "https://")):
        candidates = [url_or_domain]
    else:
        candidates = [f"https://{domain}", f"http://{domain}"]

    import httpx

    headers = {
        "User-Agent": "DNS-Shield-Security-Scanner/1.0 (+https://github.com/Manohar12095/DNS-Shield)"
    }

    last_error: Optional[str] = None
    for target in candidates:
        try:
            async with httpx.AsyncClient(timeout=6.0, follow_redirects=True, max_redirects=5) as client:
                async with client.stream("GET", target, headers=headers) as resp:
                    # Read at most 64KB to extract title & meta description safely
                    chunks: List[bytes] = []
                    total = 0
                    async for chunk in resp.aiter_bytes():
                        chunks.append(chunk)
                        total += len(chunk)
                        if total >= 65536:
                            break
                    body_text = b"".join(chunks).decode("utf-8", errors="ignore")

                    title_match = re.search(r"<title[^>]*>(.*?)</title>", body_text, re.IGNORECASE | re.DOTALL)
                    title = html.unescape(re.sub(r"\s+", " ", title_match.group(1)).strip()) if title_match else None

                    desc_match = re.search(
                        r'<meta[^>]+name=["\']description["\'][^>]+content=["\'](.*?)["\']',
                        body_text,
                        re.IGNORECASE | re.DOTALL,
                    )
                    if not desc_match:
                        desc_match = re.search(
                            r'<meta[^>]+content=["\'](.*?)["\'][^>]+name=["\']description["\']',
                            body_text,
                            re.IGNORECASE | re.DOTALL,
                        )
                    description = html.unescape(re.sub(r"\s+", " ", desc_match.group(1)).strip()) if desc_match else None

                    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                    security_headers = {
                        "strict_transport_security": bool(resp_headers.get("strict-transport-security")),
                        "content_security_policy": bool(resp_headers.get("content-security-policy")),
                        "x_frame_options": resp_headers.get("x-frame-options"),
                        "x_content_type_options": resp_headers.get("x-content-type-options"),
                    }

                    final_url = str(resp.url)
                    return {
                        "reachable": True,
                        "probed_url": target,
                        "final_url": final_url,
                        "redirected": final_url.rstrip("/") != target.rstrip("/"),
                        "uses_https": final_url.startswith("https://"),
                        "status_code": resp.status_code,
                        "server": resp_headers.get("server"),
                        "content_type": resp_headers.get("content-type"),
                        "title": title[:160] if title else None,
                        "description": description[:280] if description else None,
                        "security_headers": security_headers,
                    }
        except Exception as e:
            last_error = str(e)
            continue

    return {
        "reachable": False,
        "error": last_error or "Connection failed or timed out",
    }


async def duckduckgo_search(query: str) -> str:
    """
    Free DuckDuckGo Instant Answer API lookup.
    Returns a short summary string about the query.
    """
    try:
        import httpx

        async with httpx.AsyncClient(timeout=8) as client:
            resp = await client.get(
                "https://api.duckduckgo.com/",
                params={"q": query, "format": "json", "no_html": "1", "skip_disambig": "1"},
            )
            data = resp.json()
            abstract = data.get("AbstractText", "")
            if abstract:
                return abstract
            topics = data.get("RelatedTopics", [])
            if topics:
                first = topics[0]
                if isinstance(first, dict):
                    return first.get("Text", "")
            return ""
    except Exception as e:
        logger.warning(f"DuckDuckGo search failed: {e}")
        return ""


async def _duckduckgo_html_results(query: str, max_results: int = 5) -> List[Dict[str, str]]:
    """Fetch web search snippets from DuckDuckGo HTML endpoint."""
    try:
        import httpx

        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        }
        async with httpx.AsyncClient(timeout=8, follow_redirects=True) as client:
            resp = await client.get(
                "https://html.duckduckgo.com/html/",
                params={"q": query},
                headers=headers,
            )
            if resp.status_code != 200:
                return []
            body = resp.text

        # Parse result blocks
        blocks = re.findall(
            r'<a[^>]*class="result__a"[^>]*href="(.*?)"[^>]*>(.*?)</a>.*?<a[^>]*class="result__snippet"[^>]*>(.*?)</a>',
            body,
            re.IGNORECASE | re.DOTALL,
        )
        results: List[Dict[str, str]] = []
        for raw_href, raw_title, raw_snippet in blocks:
            title = html.unescape(re.sub(r"<[^>]+>", "", raw_title)).strip()
            snippet = html.unescape(re.sub(r"<[^>]+>", "", raw_snippet)).strip()
            href = html.unescape(raw_href)
            if "uddg=" in href:
                parsed = urlparse(href)
                for part in parsed.query.split("&"):
                    if part.startswith("uddg="):
                        href = unquote(part[5:])
                        break
            if title and snippet:
                results.append({
                    "title": title,
                    "url": href,
                    "snippet": snippet,
                    "source": "DuckDuckGo Web",
                })
            if len(results) >= max_results:
                break
        return results
    except Exception as e:
        logger.warning(f"DuckDuckGo HTML search failed: {e}")
        return []


def _clean_research_query(query: str) -> str:
    """Strip conversational filler so search engines and Wikipedia hit the core topic."""
    q = query.strip()
    prefixes = (
        r"^(?:hey|hi|hello|please|can you|could you|would you|tell me|explain|"
        r"what is meant by|what is|what are|who is|who was|how does|how do|"
        r"how to|why does|why is|research about|research on|research|search for|"
        r"define|meaning of|describe|give me details about|give me info on)\s+"
    )
    for _ in range(3):
        cleaned = re.sub(prefixes, "", q, flags=re.IGNORECASE).strip()
        if cleaned == q:
            break
        q = cleaned
    return q.rstrip("?!.").strip() or query.strip()


async def _wikipedia_research(query: str, max_results: int = 2) -> List[Dict[str, str]]:
    """Query Wikipedia search & full intro extracts for authoritative context."""
    try:
        import httpx

        clean_q = _clean_research_query(query)
        headers = {"User-Agent": "DNS-Shield-Research-Bot/1.0"}
        async with httpx.AsyncClient(timeout=7, headers=headers) as client:
            search_resp = await client.get(
                "https://en.wikipedia.org/w/api.php",
                params={
                    "action": "query",
                    "list": "search",
                    "srsearch": clean_q,
                    "srlimit": max_results,
                    "format": "json",
                },
            )
            if search_resp.status_code != 200:
                return []
            items = search_resp.json().get("query", {}).get("search", [])
            results: List[Dict[str, str]] = []
            for item in items[:max_results]:
                title = item.get("title", "")
                if not title:
                    continue
                extract_resp = await client.get(
                    "https://en.wikipedia.org/w/api.php",
                    params={
                        "action": "query",
                        "prop": "extracts|info",
                        "exintro": "1",
                        "explaintext": "1",
                        "inprop": "url",
                        "titles": title,
                        "format": "json",
                    },
                )
                extract_text = ""
                page_url = f"https://en.wikipedia.org/wiki/{quote_plus(title.replace(' ', '_'))}"
                if extract_resp.status_code == 200:
                    pages = extract_resp.json().get("query", {}).get("pages", {})
                    for page in pages.values():
                        extract_text = (page.get("extract") or "").strip()
                        page_url = page.get("fullurl") or page_url
                        break
                if not extract_text:
                    summary_resp = await client.get(
                        f"https://en.wikipedia.org/api/rest_v1/page/summary/{quote_plus(title.replace(' ', '_'))}"
                    )
                    if summary_resp.status_code == 200:
                        sdata = summary_resp.json()
                        extract_text = sdata.get("extract", "")
                        page_url = sdata.get("content_urls", {}).get("desktop", {}).get("page", page_url)
                if extract_text:
                    results.append({
                        "title": title,
                        "url": page_url,
                        "snippet": extract_text[:1400],
                        "source": "Wikipedia",
                    })
            return results
    except Exception as e:
        logger.warning(f"Wikipedia research failed: {e}")
        return []


async def web_research(query: str, max_results: int = 5) -> Dict[str, Any]:
    """
    Perform parallel multi-source web research (DuckDuckGo Instant Answer,
    DuckDuckGo Web Snippets, and Wikipedia).
    """
    clean_q = _clean_research_query(query)
    ia_task = asyncio.create_task(duckduckgo_search(clean_q))
    ddg_task = asyncio.create_task(_duckduckgo_html_results(clean_q, max_results=max_results))
    wiki_task = asyncio.create_task(_wikipedia_research(clean_q, max_results=2))

    ia_summary, ddg_results, wiki_results = await asyncio.gather(ia_task, ddg_task, wiki_task)

    combined: List[Dict[str, str]] = []
    seen_urls = set()
    for item in wiki_results + ddg_results:
        u = item.get("url", "")
        if u and u in seen_urls:
            continue
        seen_urls.add(u)
        combined.append(item)

    return {
        "query": clean_q,
        "instant_summary": ia_summary,
        "results": combined[:max_results + 2],
    }


async def full_domain_lookup(domain: str) -> Dict[str, Any]:
    """
    Perform parallel DNS + WHOIS + web research lookup.
    Returns consolidated result for LLM context and API callers.
    """
    dns_task = asyncio.create_task(lookup_dns_records(domain))
    research_task = asyncio.create_task(
        web_research(f"{domain} website reputation security", max_results=4)
    )

    loop = asyncio.get_event_loop()
    whois_result = await loop.run_in_executor(None, lookup_whois, domain)

    dns_records = await dns_task
    research = await research_task

    web_summary = research.get("instant_summary") or ""
    if not web_summary and research.get("results"):
        web_summary = " | ".join(
            f"{r['title']}: {r['snippet'][:180]}" for r in research["results"][:3]
        )

    return {
        "domain": domain,
        "dns_records": dns_records,
        "whois": whois_result,
        "web_summary": web_summary,
        "web_results": research.get("results", []),
    }
