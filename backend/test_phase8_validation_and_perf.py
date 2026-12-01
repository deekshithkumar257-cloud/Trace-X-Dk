"""
Phase 8 Automated Verification Suite for TraceX:
- Empty DB zero-case initialization & demo idempotency
- Phase 5 IP/Host separation, Auth vs Network distinction, Event 4688 provenance, Claim traceability
- Phase 5.5 MITRE sufficiency enforcement
- Phase 6 Scoring audit (Severity, Confidence, Asset Importance, Priority formula sum)
- Phase 8.2 Edge cases (missing fields, loopback, unicode, long raw telemetry, invalid timestamps)
- Phase 4 SQLite indexes & FastAPI GZip compression
- Phase 10 Reference incident (m.vasquez 9-event pivot) PDF & CSV reconciliation + SHA-256 header
"""
import hashlib
import os
import re
import sys

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(__file__))

import database
from detector import run_correlation_engine
from exporter import generate_csv_export, generate_pdf_report, prepare_pdf_report_context
from main import app
from normalizer import normalize_timestamp
from prioritizer import evaluate_alert_prioritization
from report_validator import (
    analyze_raw_vs_normalized_provenance,
    build_network_and_host_context,
    classify_ip_address,
    extract_pdf_text,
    normalize_mitre_sufficiency,
    validate_report_integrity,
)
from sample_data import get_canonical_scenario


@pytest.fixture(autouse=True)
def clean_isolated_db():
    database.init_db()
    database.clear_db()
    yield
    database.clear_db()


def test_empty_db_has_zero_cases_and_demo_load_idempotent():
    with TestClient(app) as client:
        assert client.get("/api/events").json()["total_count"] == 0
        assert client.get("/api/alerts").json()["count"] == 0
        assert client.get("/api/cases").json()["cases"] == []
        stats = client.get("/api/stats").json()
        assert stats["total_events"] == 0
        assert stats["correlated_alerts"] == 0

        r1 = client.post("/api/load-sample/canonical")
        assert r1.status_code == 200
        assert r1.json()["events_count"] == 16
        assert client.get("/api/events").json()["total_count"] == 16
        assert client.get("/api/alerts").json()["count"] == 5
        assert len(client.get("/api/cases").json()["cases"]) == 1

        # Second click must be idempotent (no duplicate events/alerts/cases)
        r2 = client.post("/api/load-sample/canonical")
        assert r2.status_code == 200
        assert client.get("/api/events").json()["total_count"] == 16
        assert client.get("/api/alerts").json()["count"] == 5
        assert len(client.get("/api/cases").json()["cases"]) == 1


def test_reference_mvasquez_ip_separation_and_4688_provenance():
    events = get_canonical_scenario()
    database.insert_events_batch(events)
    alerts = run_correlation_engine(events)
    pivot_alert, pivot_eids = next(
        (a, ids) for a, ids in alerts if a["rule_id"] == "RULE-SEC-001-CANONICAL-PIVOT"
    )
    assert len(pivot_eids) == 9
    database.insert_alert(pivot_alert, pivot_eids)
    loaded = database.get_alert_by_id(pivot_alert["id"])

    ctx = prepare_pdf_report_context(
        alert=loaded,
        all_events=events,
        all_alerts=[loaded],
        stats=database.get_stats_aggregated(),
    )
    net_ctx = ctx["network_context"]

    # 10.0.1.50 is an authentication target (AUTH-SRV01), NOT a network connection destination
    auth_ips = {t.get("ip") for t in net_ctx["authentication_targets"]}
    net_dest_ips = {d.get("ip") for d in net_ctx["network_connection_destinations"]}
    assert "10.0.1.50" in auth_ips
    assert "10.0.1.50" not in net_dest_ips

    # 127.0.0.1 is loopback and excluded from remote destinations
    assert "127.0.0.1" in net_ctx["loopback_ips"]
    assert "127.0.0.1" not in net_dest_ips

    # Verified network destinations are strictly 10.0.2.20 (FILE-SRV02) & 10.0.3.10 (PROD-DB01)
    assert net_dest_ips == {"10.0.2.20", "10.0.3.10"}

    # Event ID 4688 provenance separates raw fields vs correlation/normalization IP enrichment
    prov_4688 = next(p for p in ctx["provenance_rows"] if p["event_id"] == "evt-sys-007")
    assert prov_4688["is_windows_4688"] is True
    assert any("192.168.1.105" in f or "127.0.0.1" in f for f in prov_4688["correlation_enrichment_fields"])

    # Evidence-to-claim traceability uses allowed classifications
    allowed_classes = {"OBSERVED", "CORRELATED", "INFERRED", "ESTIMATED", "UNVERIFIED", "NOT_AVAILABLE"}
    assert ctx["evidence_traceability"]
    for c in ctx["evidence_traceability"]:
        assert c["classification"] in allowed_classes

    # Counters match reference 9-event breakdown (6 AUTH, 2 NETWORK, 1 SYSTEM)
    assert ctx["counters"]["incident_event_count"] == 9
    assert ctx["counters"]["incident_category_counts"] == {"AUTHENTICATION": 6, "NETWORK": 2, "SYSTEM": 1}

    # PDF + CSV consistency + SHA-256 digest
    pdf_bytes = generate_pdf_report(alert=loaded, all_events=events, all_alerts=[loaded], stats=database.get_stats_aggregated(), validate=True)
    txt = extract_pdf_text(pdf_bytes)
    assert "9 of 9 Incident Events" in txt
    assert "9 of 9 Incident Records" in txt
    assert "Event ID 4688 Provenance Boundary" in txt
    assert ctx["context_sha256"] in re.sub(r"\s+", "", txt)

    csv_str = generate_csv_export([e for e in events if e["id"] in pivot_eids])
    for eid in pivot_eids:
        assert eid in txt
        assert eid in csv_str


def test_mitre_sufficiency_never_sufficient_when_missing_mandatory_dc():
    assert normalize_mitre_sufficiency({
        "mapping_status": "Validated",
        "evidence_sufficiency": "Sufficient",
        "available_telemetry": ["DC0002"],
        "missing_telemetry": [],
    }) == "SUFFICIENT"

    assert normalize_mitre_sufficiency({
        "mapping_status": "Candidate",
        "evidence_sufficiency": "Sufficient",
        "available_telemetry": ["DC0002"],
        "missing_telemetry": ["DC0032"],
    }) == "PARTIALLY SUFFICIENT"

    assert normalize_mitre_sufficiency({
        "mapping_status": "Insufficient Evidence",
        "evidence_sufficiency": "Insufficient",
        "available_telemetry": [],
        "missing_telemetry": ["DC0032"],
    }) == "INSUFFICIENT"

    assert normalize_mitre_sufficiency({"platform_applicable": False}) == "NOT APPLICABLE"
    assert normalize_mitre_sufficiency({"validation_status": "Not Assessed"}) == "NOT EVALUATED"


def test_scoring_formula_consistency_and_missing_values():
    res = evaluate_alert_prioritization(
        rule_severity="Critical",
        base_risk=90,
        supporting_events=[
            {"id": "S1", "timestamp": "2026-10-13T02:14:10Z", "category": "AUTHENTICATION", "severity_score": 6.0},
            {"id": "S2", "timestamp": None, "category": "NETWORK", "severity_score": 8.5, "dest_ip": "10.0.2.20"},
        ],
        rule_id="RULE-SEC-001-CANONICAL-PIVOT",
        has_lateral=True,
        missing_entities=["primary user account"],
        primary_host=None,
        targeted_hosts=None,
        rule_reliability=0.92,
    )
    bd = res["priority_breakdown"]
    contribs = bd["contributions"]
    assert abs(sum(bd["weights"].values()) - 1.0) < 0.01
    assert abs(round(sum(contribs.values())) - res["priority_score"]) <= 1
    assert res["asset_classification"] == "Unknown"


def test_edge_cases_unicode_long_raw_nulls_and_loopback():
    assert classify_ip_address(None)["scope"] == "Not Recorded"
    assert classify_ip_address("127.0.0.1")["is_loopback"] is True
    assert classify_ip_address("10.0.0.1")["is_private"] is True
    assert classify_ip_address("8.8.4.4")["is_public"] is True
    assert classify_ip_address("203.0.113.5")["is_simulated"] is True
    assert normalize_timestamp("not-a-timestamp").normalized is None

    long_raw = "EXEC_CMD=" + ("A" * 2400) + "_UNICODE_αβγ_END"
    events = [
        {
            "id": "EDGE-001",
            "timestamp": "2026-10-13T02:14:10Z",
            "category": "AUTHENTICATION",
            "event_type": "failed_login",
            "user": None,
            "source_ip": None,
            "dest_ip": "127.0.0.1",
            "host": "LONG-ENTERPRISE-HOSTNAME-BUILDING-42-RACK-99",
            "dest_host": None,
            "action": "failed",
            "severity_score": 6.0,
            "status": "failure",
            "raw_log": long_raw,
            "metadata": {"_timestamp_status": "ok"},
        }
    ]
    alert = {
        "id": "ALT-EDGE-001",
        "title": "Unicode & Long Payload Edge Alert",
        "severity": "Medium",
        "risk_score": 60,
        "rule_id": "RULE-TEST-EDGE",
        "first_seen": "2026-10-13T02:14:10Z",
        "last_seen": "2026-10-13T02:14:10Z",
        "what_happened": "Edge case test with null user and 2400-char payload.",
        "why_correlated": "Edge test.",
        "what_remains_uncertain": "Missing user and source IP.",
        "supporting_events": events,
        "supporting_event_ids": ["EDGE-001"],
        "mitre_version": "20.1",
        "mitre_tactics": [],
    }
    pdf_bytes = generate_pdf_report(alert=alert, all_events=events, all_alerts=[alert], validate=True)
    txt = extract_pdf_text(pdf_bytes)
    assert "EDGE-001" in txt
    assert "_UNICODE_" in txt
    assert re.sub(r"\s+", "", long_raw) in re.sub(r"\s+", "", txt)

    # Empty state context passes cleanly
    empty_ctx = prepare_pdf_report_context(all_events=[], all_alerts=[], stats={"total_events": 0})
    assert empty_ctx["is_empty_state"] is True
    assert validate_report_integrity(empty_ctx)["passed"] is True


def test_sqlite_indexes_gzip_and_pdf_sha256_header():
    conn = database.get_db()
    idx_names = {
        r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
    }
    conn.close()
    for expected in (
        "idx_events_severity",
        "idx_events_host_ts",
        "idx_alerts_rule_id",
        "idx_alerts_severity",
        "idx_alerts_primary_user",
        "idx_alerts_primary_host",
    ):
        assert expected in idx_names, f"Missing SQLite index {expected}"

    with TestClient(app) as client:
        client.post("/api/load-sample/canonical")
        res_cov = client.get("/api/mitre/coverage", headers={"Accept-Encoding": "gzip"})
        assert res_cov.status_code == 200
        assert res_cov.headers.get("content-encoding") == "gzip"

        res_pdf = client.get("/api/reports/pdf")
        assert res_pdf.status_code == 200
        sha_hdr = res_pdf.headers.get("x-report-sha256")
        assert sha_hdr and sha_hdr == hashlib.sha256(res_pdf.content).hexdigest()
