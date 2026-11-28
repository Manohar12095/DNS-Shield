"""Unit tests for URL/domain extraction, URL structural inspection, and built-in chat responses."""
import sys
from unittest.mock import MagicMock

# Ensure tests can run even if optional ORM/heavy deps aren't installed in minimal env
if "sqlalchemy" not in sys.modules:
    sys.modules["sqlalchemy"] = MagicMock()
    sys.modules["sqlalchemy.orm"] = MagicMock()
if "app.models.models" not in sys.modules:
    sys.modules["app.models.models"] = MagicMock()

from app.ml.features import extract_per_query_features
from app.services.chat_research import (
    build_local_unlimited_response,
    build_scan_metadata,
    execute_chat_task,
    extract_all_targets_from_message,
    extract_target_from_message,
    inspect_url_structure,
)


class TestExtractTarget:
    def test_extracts_full_https_url(self):
        res = extract_target_from_message(
            "Please scan https://aGVsbG93b3JsZA.evil-tunnel.net:8443/exfil?token=abc right now"
        )
        assert res is not None
        assert res["is_url"] is True
        assert res["scheme"] == "https"
        assert res["domain"] == "agvsbg93b3jsza.evil-tunnel.net"
        assert res["port"] == 8443
        assert res["path"] == "/exfil"
        assert res["query"] == "token=abc"

    def test_extracts_bare_domain(self):
        res = extract_target_from_message("Check www.google.com for tunneling")
        assert res is not None
        assert res["domain"] == "www.google.com"

    def test_ignores_file_extensions(self):
        assert extract_target_from_message("How do I upload logs.csv or capture.pcap?") is None
        assert extract_target_from_message("Look at main.py and App.tsx") is None

    def test_ignores_plain_question(self):
        assert extract_target_from_message("How does DNS Shield calculate Shannon entropy?") is None


class TestInspectUrlStructure:
    def test_flags_suspicious_url_signals(self):
        target = extract_target_from_message("http://aGVsbG93b3JsZHRlc3RkYXRh.evil.xyz:8080/run?cmd=id")
        feats = extract_per_query_features(target["domain"])
        signals = inspect_url_structure(target, feats)
        labels = [s["label"] for s in signals]
        assert any("Unencrypted HTTP" in l for l in labels)
        assert any("Non-Standard Port" in l for l in labels)
        assert any("High-Abuse TLD" in l for l in labels)
        assert any("Encoded Payload" in l for l in labels)

    def test_clean_url(self):
        target = extract_target_from_message("https://github.com/Manohar12095/DNS-Shield")
        feats = extract_per_query_features(target["domain"])
        signals = inspect_url_structure(target, feats)
        assert signals[0]["severity"] == "clean"


class TestLocalSynthesizer:
    def test_platform_guide_response(self):
        ctx = {
            "page_context": "/analyze",
            "total_scans": 12,
            "flagged_count": 3,
            "high_volume_count": 1,
            "low_and_slow_count": 1,
            "thresholds": {"burst_threshold": 50.0, "entropy_threshold": 3.5, "beaconing_threshold": 0.1},
        }
        resp = build_local_unlimited_response("How does this website work and what features does it have?", None, None, ctx)
        assert "DNS Shield" in resp
        assert "XGBoost" in resp
        assert "SHAP" in resp
        assert "/analyze" in resp

    def test_url_scan_report_and_metadata(self):
        target = extract_target_from_message("https://aGVsbG93b3JsZHRlc3RkYXRh.evil-tunnel.net")
        feats = extract_per_query_features(target["domain"])
        scan_data = {
            "target": target,
            "domain": target["domain"],
            "raw_input": target["raw_input"],
            "verdict": "High",
            "combined_risk_score": 92.5,
            "ml_result": {
                "is_tunneling": True,
                "confidence": 0.95,
                "risk_score": 88.0,
                "evidence_text": "High entropy and Base64 payload.",
                "feature_contributions": [{"feature": "entropy", "value": 4.2, "impact": 0.65}],
                "raw_features": feats,
            },
            "dns_records": [{"record_type": "A", "value": "93.184.216.34"}],
            "whois": {"registrar": "Example Registrar", "creation_date": "2026-11-20", "age_days": 7},
            "http_info": {"reachable": False, "error": "Connection refused"},
            "url_signals": inspect_url_structure(target, feats),
            "web_summary": "",
            "web_results": [],
        }
        ctx = {"page_context": "/", "total_scans": 1, "flagged_count": 1, "high_volume_count": 0, "low_and_slow_count": 0,
               "thresholds": {"burst_threshold": 50.0, "entropy_threshold": 3.5, "beaconing_threshold": 0.1}}
        report = build_local_unlimited_response("scan this", scan_data, None, ctx)
        assert "92.5/100" in report
        assert "93.184.216.34" in report
        assert "Example Registrar" in report

        meta_str = build_scan_metadata(scan_data=scan_data)
        assert meta_str is not None
        assert "92.5" in meta_str

    def test_conversational_greetings_and_followup(self):
        ctx = {"page_context": "/", "total_scans": 3, "flagged_count": 1, "high_volume_count": 0, "low_and_slow_count": 0,
               "thresholds": {"burst_threshold": 50.0, "entropy_threshold": 3.5, "beaconing_threshold": 0.1}}
        hi_reply = build_local_unlimited_response("hi", None, None, ctx)
        assert "DNS Shield AI" in hi_reply
        assert "API key" not in hi_reply

        meta = build_scan_metadata(scan_data={
            "target": {"domain": "evil.net"},
            "domain": "evil.net",
            "raw_input": "evil.net",
            "verdict": "High",
            "combined_risk_score": 88.0,
            "ml_result": {"is_tunneling": True, "confidence": 0.9, "risk_score": 88.0,
                          "evidence_text": "High entropy.", "feature_contributions": [], "raw_features": {"entropy": 4.1}},
            "dns_records": [],
            "whois": {"registrar": "TestReg", "age_days": 5},
            "http_info": {"reachable": False},
            "url_signals": [],
        })
        history = [{"role": "assistant", "content": "Scan done", "metadata_json": meta}]
        followup = build_local_unlimited_response("why was it flagged?", None, None, ctx, history=history)
        assert "evil.net" in followup
        assert "88.0/100" in followup

    def test_multi_target_and_tasks(self):
        targets = extract_all_targets_from_message("compare https://google.com and https://evil-tunnel.net")
        assert len(targets) == 2

        db_mock = MagicMock()
        nav = execute_chat_task("open analyze page", db_mock)
        assert nav is not None and nav["client_action"] == {"type": "navigate", "path": "/analyze"}

        b64 = execute_chat_task("decode aGVsbG93b3JsZA==", db_mock)
        assert b64 is not None and "helloworld" in b64["reply"]

        calc = execute_chat_task("calculate 12 * 8", db_mock)
        assert calc is not None and "96" in calc["reply"]

