import os
import uuid
import json
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Query, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse, Response
import yaml

from database import (
    init_db, clear_db, clear_active_telemetry, event_exists, filter_new_events,
    insert_event, insert_events_batch, insert_alert, get_all_events,
    get_events_paginated, get_stats_aggregated, get_event_by_id,
    get_all_alerts, get_alert_by_id, record_case_audit_log, update_alert_workflow, get_db
)
from normalizer import normalize_json_payload, normalize_csv_payload
from detector import run_correlation_engine, LAST_CORRELATION_DIAGNOSTICS
from graph_builder import build_traceback_graph as _build_traceback_graph_impl, build_entity_graph
from mitre_stix import (
    ensure_stix_initialized, import_stix_bundle, list_stix_versions,
    activate_stix_version, compare_stix_versions, compute_mitre_coverage, build_navigator_layer,
    remap_alert_mitre_safe,
)
from rule_engine import (
    ensure_rules_initialized, get_all_rules, save_rule, toggle_rule,
    validate_rule_definition, RuleValidationError
)
from sample_data import get_canonical_scenario, save_sample_datasets
from exporter import (
    generate_pdf_report, generate_csv_export, _format_timestamp_for_export,
    prepare_pdf_report_context
)
from report_validator import ReportIntegrityError, compute_pdf_sha256, validate_report_integrity
from models import (
    CaseCreateRequest, CaseUpdateRequest, CaseNoteCreate, PlaybookSimulateRequest,
    AlertWorkflowUpdateRequest, RuleValidateRequest, RuleToggleRequest, MitreStixImportRequest
)

logger = logging.getLogger("tracex")


def _utc_now_iso() -> str:
    """Return a clean UTC timestamp without +00:00Z suffix collision."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

# Secure, Explicit CORS Configuration
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.environ.get(
        "ALLOWED_ORIGINS",
        "http://localhost:5174,http://127.0.0.1:5174,http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173"
    ).split(",")
    if origin.strip()
]

@asynccontextmanager
async def lifespan(app: FastAPI):
    # ── Startup ──────────────────────────────────────────────────────────────
    # Idempotent initialization that strictly preserves existing records,
    # cases, notes, and audits. Never auto-seeds demo telemetry on startup.
    try:
        init_db()
        if os.environ.get("TRACEX_CLEAN_START", "").strip().lower() in ("1", "true", "yes"):
            clear_db()
            logger.info("TRACEX_CLEAN_START enabled — telemetry and case tables cleared on startup.")
        ensure_stix_initialized()
        ensure_rules_initialized()
        datasets_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "datasets")
        sample_files = (
            os.path.join(datasets_dir, "sample_attack_lateral_movement.json"),
            os.path.join(datasets_dir, "sample_attack_lateral_movement.csv"),
            os.path.join(datasets_dir, "sample_data_exfiltration.json"),
        )
        if not all(os.path.exists(p) and os.path.getsize(p) > 0 for p in sample_files):
            save_sample_datasets()
        logger.info("TraceX SOC backend started — database initialized (0 demo auto-seeding).")
    except Exception as exc:  # pragma: no cover
        logger.error("Startup initialization error: %s", exc, exc_info=True)
        raise
    yield
    # ── Shutdown ─────────────────────────────────────────────────────────────
    logger.info("TraceX SOC backend shutting down.")

app = FastAPI(
    title="TraceX SOC Backend",
    description="Cybersecurity Incident Correlation & Visualization System",
    version="2.5.0",
    lifespan=lifespan,
)

app.add_middleware(GZipMiddleware, minimum_size=1000)
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def load_canonical_data():
    """Loads canonical brute force and lateral movement dataset while preserving cases."""
    clear_active_telemetry()
    canonical_events = get_canonical_scenario()
    insert_events_batch(canonical_events)
    
    # Run modular correlation engine
    alerts = run_correlation_engine(canonical_events)
    for alert, event_ids in alerts:
        insert_alert(alert, event_ids)
        
    # Auto-create initial investigation case for the critical incident if no cases exist
    conn = get_db()
    cursor = conn.cursor()
    existing_cases_cnt = cursor.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
    
    if alerts and existing_cases_cnt == 0:
        critical_alert = alerts[0][0]
        case_id = f"CASE-2026-{uuid.uuid4().hex[:4].upper()}"
        now = _utc_now_iso()
        cursor.execute("""
        INSERT INTO cases (id, title, severity, status, assigned_to, summary, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            case_id,
            f"Investigation: {critical_alert['title']}",
            critical_alert['severity'],
            "In Progress",
            "SOC Tier 2 Analyst",
            "Automatic case opened from high-confidence correlation alert. Immediate review requested.",
            now, now
        ))
        
        # Link alert to case
        cursor.execute("UPDATE alerts SET case_id = ? WHERE id = ?", (case_id, critical_alert["id"]))
        
        # Add initial note
        cursor.execute("""
        INSERT INTO case_notes (id, case_id, author, content, created_at)
        VALUES (?, ?, ?, ?, ?)
        """, (
            f"note-{uuid.uuid4().hex[:6]}",
            case_id,
            "SOC Tier 2 Lead",
            "Triage initiated: Correlated authentication failures followed by successful session and internal remote service connections.",
            now
        ))
        
        conn.commit()
        conn.close()
        
        # Record hash-chained audit log
        record_case_audit_log(
            case_id=case_id,
            action="CASE_CREATED",
            details=f"Case auto-created from correlated alert {critical_alert['id']}",
            performed_by="Correlation Engine v2.4",
            timestamp=now
        )
        cases_count = 1
    else:
        conn.close()
        cases_count = existing_cases_cnt

    return {
        "events_count": len(canonical_events),
        "alerts_count": len(alerts),
        "cases_count": cases_count,
    }

# -----------------------------------------------------------------------------
# Core Status, Health & Observability Endpoints
# -----------------------------------------------------------------------------
@app.get("/api/health")
def health_check():
    """Liveness probe: verifies process is responding."""
    return {
        "status": "healthy",
        "service": "TraceX Incident Correlation Engine",
        "mode": "Defensive Synthetic SOC Sandbox",
        "timestamp": _utc_now_iso()
    }

@app.get("/api/ready")
def readiness_check():
    """Readiness probe: verifies database connectivity and core table availability."""
    try:
        conn = get_db()
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        conn.close()
        required_tables = {"events", "alerts", "alert_events", "cases", "case_notes", "case_audit_logs"}
        is_ready = required_tables.issubset(set(tables))
        return {
            "ready": is_ready,
            "database": "connected",
            "schema_verified": is_ready,
            "timestamp": _utc_now_iso()
        }
    except Exception:
        return JSONResponse(
            status_code=503,
            content={
                "ready": False,
                "database": "unreachable",
                "timestamp": _utc_now_iso()
            }
        )

@app.get("/api/stats")
def get_stats():
    # Database-aggregated statistics via SQLite
    return get_stats_aggregated()

# -----------------------------------------------------------------------------
# Events Endpoints
# -----------------------------------------------------------------------------
@app.get("/api/events")
def list_events(
    category: Optional[str] = Query(None),
    severity_min: Optional[float] = Query(None),
    search: Optional[str] = Query(None),
    limit: Optional[int] = Query(None),
    page: int = Query(1, ge=1),
    page_size: Optional[int] = Query(None, ge=1, le=2000)
):
    eff_page_size = limit if limit is not None else (page_size if page_size is not None else 500)
    events, total_count = get_events_paginated(
        page=page,
        page_size=eff_page_size,
        category=category,
        severity_min=severity_min,
        search=search
    )
    total_pages = max(1, (total_count + eff_page_size - 1) // eff_page_size) if total_count > 0 else 1
    return {
        "count": len(events),
        "total_count": total_count,
        "page": page,
        "page_size": eff_page_size,
        "total_pages": total_pages,
        "events": events
    }

@app.get("/api/events/scatter")
def get_scatter_events(
    category: Optional[str] = Query(None),
    severity_min: Optional[float] = Query(None),
    search: Optional[str] = Query(None)
):
    events = get_all_events(limit=2000, category=category, severity_min=severity_min, search=search)
    scatter_points = []
    for e in events:
        ts = e.get("timestamp") or ""
        scatter_points.append({
            "id": e["id"],
            "timestamp": ts,
            "time_display": ts[11:19] if len(ts) >= 19 else ts,
            "severity_score": e["severity_score"],
            "category": e["category"],
            "event_type": e["event_type"],
            "user": e.get("user") or "N/A",
            "host": e.get("host") or "N/A",
            "dest_host": e.get("dest_host") or e.get("dest_ip") or "N/A",
            "action": e.get("action", "unknown"),
            "status": e.get("status", "unknown")
        })
    return scatter_points

@app.get("/api/events/{event_id}")
def get_event_detail(event_id: str):
    event = get_event_by_id(event_id)
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    return event

# -----------------------------------------------------------------------------
# Alerts & Traceback Endpoints
# -----------------------------------------------------------------------------
@app.get("/api/alerts")
def list_alerts():
    alerts = get_all_alerts()
    return {
        "count": len(alerts),
        "alerts": alerts
    }

@app.get("/api/alerts/{alert_id}")
def get_alert_detail(alert_id: str):
    alert = get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    traceback = build_traceback_graph(alert)
    alert["traceback_graph"] = traceback

    case_obj = None
    if alert.get("case_id"):
        conn = get_db()
        try:
            row = conn.execute("SELECT id, title, status, assigned_to FROM cases WHERE id = ?", (alert["case_id"],)).fetchone()
            if row:
                case_obj = dict(row)
        finally:
            conn.close()

    alert["entity_graph"] = build_entity_graph(alert, case=case_obj, related_alerts=alert.get("related_alerts"))
    return alert


@app.post("/api/alerts/{alert_id}/remap-mitre")
def remap_alert_mitre_endpoint(alert_id: str, version: Optional[str] = Query(None)):
    try:
        return remap_alert_mitre_safe(alert_id, target_version=version)
    except ValueError as exc:
        msg = str(exc)
        status = 404 if "not found" in msg.lower() else 400
        raise HTTPException(status_code=status, detail=msg)

@app.put("/api/alerts/{alert_id}/workflow")
def update_alert_workflow_endpoint(alert_id: str, req: AlertWorkflowUpdateRequest):
    try:
        updated = update_alert_workflow(
            alert_id=alert_id,
            timestamp=_utc_now_iso(),
            status=req.status,
            assigned_to=req.assigned_to,
            note=req.note,
            author=req.author or "SOC Tier 2 Analyst",
            case_id=req.case_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not updated:
        raise HTTPException(status_code=404, detail="Alert not found")
    updated["traceback_graph"] = build_traceback_graph(updated)
    updated["entity_graph"] = build_entity_graph(updated, related_alerts=updated.get("related_alerts"))
    return {"success": True, "alert": updated}

@app.get("/api/alerts/{alert_id}/related")
def get_alert_related_endpoint(alert_id: str):
    alert = get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"alert_id": alert_id, "related_alerts": alert.get("related_alerts", [])}

@app.get("/api/alerts/{alert_id}/entity-graph")
def get_alert_entity_graph_endpoint(alert_id: str):
    alert = get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    case_obj = None
    if alert.get("case_id"):
        conn = get_db()
        try:
            row = conn.execute("SELECT id, title, status, assigned_to FROM cases WHERE id = ?", (alert["case_id"],)).fetchone()
            if row:
                case_obj = dict(row)
        finally:
            conn.close()
    return build_entity_graph(alert, case=case_obj, related_alerts=alert.get("related_alerts"))

def build_traceback_graph(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Constructs React Flow graph nodes and edges strictly from verified supporting events."""
    return _build_traceback_graph_impl(alert, get_alert_fn=get_alert_by_id)

# -----------------------------------------------------------------------------
# Log Upload & Sample Data Endpoints
# -----------------------------------------------------------------------------
@app.post("/api/upload")
async def upload_log_file(
    file: UploadFile = File(...),
    mode: str = Form("append"),
    date_format: str = Form("auto"),
    time_format: str = Form("auto")
):
    filename = file.filename or "uploaded_file"
    content_bytes = await file.read()
    
    # Validate file size (max 50MB)
    if len(content_bytes) > 50 * 1024 * 1024:
        return JSONResponse(
            status_code=400,
            content={"success": False, "message": "File exceeds 50MB size limit.", "errors": ["File too large."]}
        )
    
    try:
        content_text = content_bytes.decode("utf-8")
    except UnicodeDecodeError:
        content_text = content_bytes.decode("latin-1")
        
    events = []
    errors = []
    
    if filename.endswith(".csv"):
        events, errors = normalize_csv_payload(content_text)
    elif filename.endswith(".json"):
        events, errors = normalize_json_payload(content_text)
    else:
        events, errors = normalize_json_payload(content_text)
        if not events:
            events, csv_err = normalize_csv_payload(content_text)
            if not events:
                errors.extend(csv_err)
    
    # Quality statistics — based on metadata _timestamp_status recorded by normalizer
    ts_ok       = sum(1 for e in events if e.get("metadata", {}).get("_timestamp_status") == "ok")
    ts_ambiguous = sum(1 for e in events if e.get("metadata", {}).get("_timestamp_status") == "ambiguous")
    ts_unparsed  = sum(1 for e in events if e.get("metadata", {}).get("_timestamp_status") == "unparsed")
    ts_missing   = sum(1 for e in events if e.get("metadata", {}).get("_timestamp_status") == "missing")
                
    if not events:
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "message": "Failed to parse logs from uploaded file.",
                "errors": errors or ["No valid event entries discovered."]
            }
        )
        
    upload_mode = mode.lower().strip()
    duplicates_skipped = 0
    new_events_inserted = 0

    if upload_mode in ("clear", "replace"):
        # Reset active telemetry cleanly while strictly preserving saved cases and audit records
        clear_active_telemetry()
        insert_events_batch(events)
        new_events_inserted = len(events)
        events_to_correlate = events
    else:
        new_events, duplicates_skipped = filter_new_events(events)
        insert_events_batch(new_events)
        new_events_inserted = len(new_events)
        # Re-correlate combined dataset in append mode so multi-file split attacks correlate
        events_to_correlate = get_all_events(limit=250000)

    alerts = run_correlation_engine(events_to_correlate)
    for alert, event_ids in alerts:
        insert_alert(alert, event_ids)
        
    total_db_events = get_stats_aggregated().get("total_events", len(events_to_correlate))
        
    return {
        "success": True,
        "filename": filename,
        "mode": upload_mode,
        "parsed_events_count": len(events),
        "new_events_inserted": new_events_inserted,
        "duplicates_skipped": duplicates_skipped,
        "total_database_events": total_db_events,
        "new_alerts_generated": len(alerts),
        "timestamps_normalized": ts_ok,
        "timestamps_ambiguous": ts_ambiguous,
        "timestamps_unparsed": ts_unparsed,
        "timestamps_missing": ts_missing,
        "errors": errors
    }

@app.post("/api/reset-demo")
def reset_demo():
    summary = load_canonical_data()
    return {
        "success": True,
        "message": "Demo reset successfully to canonical brute force and lateral movement scenario.",
        **summary,
    }

@app.post("/api/load-sample/{scenario_name}")
def load_sample_scenario(scenario_name: str):
    if scenario_name == "canonical":
        summary = load_canonical_data()
        return {
            "success": True,
            "message": "Loaded Canonical Attack Scenario (Brute force + Lateral movement).",
            **summary,
        }
    elif scenario_name == "exfil":
        clear_active_telemetry()
        exfil_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "datasets", "sample_data_exfiltration.json")
        with open(exfil_path, "r", encoding="utf-8") as f:
            events = json.load(f)
        insert_events_batch(events)
        alerts = run_correlation_engine(events)
        for alert, event_ids in alerts:
            insert_alert(alert, event_ids)
        return {
            "success": True,
            "message": "Loaded High-Volume Egress / Data Exfiltration scenario.",
            "events_count": len(events),
            "alerts_count": len(alerts),
        }
    else:
        summary = load_canonical_data()
        return {
            "success": True,
            "message": "Defaulted to Canonical scenario.",
            **summary,
        }

@app.post("/api/clear")
def clear_telemetry(include_cases: bool = Query(False)):
    if include_cases:
        clear_db()
        return {"success": True, "message": "All active telemetry and investigation cases cleared successfully."}
    clear_active_telemetry()
    return {"success": True, "message": "Active telemetry cleared successfully."}

# -----------------------------------------------------------------------------
# Case Management & Audit Trail Endpoints
# -----------------------------------------------------------------------------
@app.get("/api/cases")
def list_cases():
    conn = get_db()
    cursor = conn.cursor()
    try:
        rows = cursor.execute("""
            SELECT c.*, COUNT(cn.id) AS notes_count
            FROM cases c
            LEFT JOIN case_notes cn ON cn.case_id = c.id
            GROUP BY c.id
            ORDER BY c.created_at DESC
        """).fetchall()
        cases = [dict(r) for r in rows]
    finally:
        conn.close()
    return {"cases": cases}

@app.post("/api/cases")
def create_case(req: CaseCreateRequest):
    case_id = f"CASE-2026-{uuid.uuid4().hex[:4].upper()}"
    now = _utc_now_iso()
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("""
        INSERT INTO cases (id, title, severity, status, assigned_to, summary, created_at, updated_at)
        VALUES (?, ?, ?, 'Active', ?, ?, ?, ?)
        """, (case_id, req.title, req.severity, req.assigned_to, req.summary or "", now, now))

        # Link alerts
        for aid in req.alert_ids:
            cursor.execute("UPDATE alerts SET case_id = ? WHERE id = ?", (case_id, aid))

        conn.commit()
    finally:
        conn.close()

    # Append hash-chained audit log
    record_case_audit_log(
        case_id=case_id,
        action="CASE_CREATED",
        details=f"Case manually opened with {len(req.alert_ids)} linked alerts",
        performed_by=req.assigned_to,
        timestamp=now
    )
    return {"success": True, "case_id": case_id}

@app.get("/api/cases/{case_id}")
def get_case_detail(case_id: str):
    conn = get_db()
    cursor = conn.cursor()
    case_row = cursor.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if not case_row:
        conn.close()
        raise HTTPException(status_code=404, detail="Case not found")
        
    case_data = dict(case_row)
    
    # fetch linked alerts
    alerts_rows = cursor.execute("SELECT id, title, severity, risk_score FROM alerts WHERE case_id = ?", (case_id,)).fetchall()
    case_data["linked_alerts"] = [dict(a) for a in alerts_rows]
    
    # fetch notes
    notes_rows = cursor.execute("SELECT * FROM case_notes WHERE case_id = ? ORDER BY created_at ASC", (case_id,)).fetchall()
    case_data["notes"] = [dict(n) for n in notes_rows]
    
    # fetch audit logs
    audit_rows = cursor.execute("SELECT * FROM case_audit_logs WHERE case_id = ? ORDER BY timestamp DESC", (case_id,)).fetchall()
    case_data["audit_logs"] = [dict(au) for au in audit_rows]
    
    conn.close()
    return case_data

@app.put("/api/cases/{case_id}")
def update_case(case_id: str, req: CaseUpdateRequest):
    conn = get_db()
    cursor = conn.cursor()
    now = _utc_now_iso()
    try:
        exists = cursor.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone()
        if not exists:
            raise HTTPException(status_code=404, detail="Case not found")

        if req.status:
            cursor.execute("UPDATE cases SET status = ?, updated_at = ? WHERE id = ?", (req.status, now, case_id))
        if req.assigned_to:
            cursor.execute("UPDATE cases SET assigned_to = ?, updated_at = ? WHERE id = ?", (req.assigned_to, now, case_id))
        if req.summary is not None:
            cursor.execute("UPDATE cases SET summary = ?, updated_at = ? WHERE id = ?", (req.summary, now, case_id))

        conn.commit()
    finally:
        conn.close()

    if req.status:
        record_case_audit_log(
            case_id=case_id,
            action="STATUS_CHANGED",
            details=f"Status updated to '{req.status}'",
            performed_by=req.assigned_to or "Analyst",
            timestamp=now
        )
    return {"success": True}

@app.post("/api/cases/{case_id}/notes")
def add_case_note(case_id: str, req: CaseNoteCreate):
    conn = get_db()
    cursor = conn.cursor()
    now = _utc_now_iso()
    note_id = f"note-{uuid.uuid4().hex[:6]}"
    try:
        exists = cursor.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone()
        if not exists:
            raise HTTPException(status_code=404, detail="Case not found")

        cursor.execute("""
        INSERT INTO case_notes (id, case_id, author, content, created_at)
        VALUES (?, ?, ?, ?, ?)
        """, (note_id, case_id, req.author, req.content, now))

        conn.commit()
    finally:
        conn.close()

    record_case_audit_log(
        case_id=case_id,
        action="NOTE_ADDED",
        details=f"Analyst note added: {req.content[:40]}...",
        performed_by=req.author,
        timestamp=now
    )
    return {"success": True, "note_id": note_id}

# -----------------------------------------------------------------------------
# Response Playbooks (Simulated Actions Only)
# -----------------------------------------------------------------------------
@app.post("/api/playbooks/simulate")
def simulate_playbook_action(req: PlaybookSimulateRequest):
    exec_id = f"sim-{uuid.uuid4().hex[:8]}"
    now = _utc_now_iso()
    
    sim_messages = {
        "revoke_tokens": f"[SIMULATION] Session revocation payload dispatched to IdP/Okta API for target user '{req.target}'. Active JWT tokens invalidated. No live disruption occurred.",
        "quarantine_host": f"[SIMULATION] Network isolation request transmitted to simulated EDR agent on '{req.target}'. Host inbound/outbound packets redirected to containment VLAN.",
        "force_password_reset": f"[SIMULATION] Active Directory flag 'UserMustChangePasswordAtNextLogon' set for '{req.target}'. Outbound notification simulated.",
        "block_ip": f"[SIMULATION] Perimeter firewall null-route rule staged for origin IP '{req.target}' on port 443. Traffic drop rule logged in mock ACL table.",
        "snapshot_memory": f"[SIMULATION] Volatile memory snapshot command dispatched to endpoint '{req.target}'. Dump artifact preserved in simulated forensic sandbox."
    }
    
    result_text = sim_messages.get(
        req.action_name,
        f"[SIMULATION] Defensive playbook action '{req.action_name}' staged and executed safely against mock target '{req.target}'. No real infrastructure modified."
    )
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
    INSERT INTO playbook_executions (id, playbook_name, action_name, target, parameters_json, simulation_result, performed_by, timestamp, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'SUCCESS')
    """, (
        exec_id, req.playbook_name, req.action_name, req.target,
        json.dumps(req.parameters), result_text, req.analyst, now
    ))
    conn.commit()
    conn.close()
    
    return {
        "success": True,
        "execution_id": exec_id,
        "action": req.action_name,
        "target": req.target,
        "simulation_result": result_text,
        "timestamp": now,
        "ethical_notice": "SIMULATION ONLY: No destructive or unapproved network changes were committed."
    }

@app.get("/api/playbooks/history")
def get_playbook_history():
    conn = get_db()
    cursor = conn.cursor()
    rows = cursor.execute("SELECT * FROM playbook_executions ORDER BY timestamp DESC LIMIT 50").fetchall()
    history = [dict(r) for r in rows]
    conn.close()
    return {"history": history}

# -----------------------------------------------------------------------------
# Reports & Exports Endpoints
# -----------------------------------------------------------------------------
def _merge_incident_events_with_sample(
    sample_events: List[Dict[str, Any]],
    alert: Optional[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Ensures every supporting event of the active incident is preserved even when the
    general DB query is capped at 5,000 rows.
    """
    by_id: Dict[str, Dict[str, Any]] = {e["id"]: e for e in sample_events if e.get("id")}
    if alert:
        for ev in (alert.get("supporting_events") or []):
            if ev.get("id") and ev["id"] not in by_id:
                by_id[ev["id"]] = ev
    return sorted(by_id.values(), key=lambda x: x.get("timestamp") or "")


@app.get("/api/reports/pdf")
def export_general_pdf_report(
    date_format: Optional[str] = Query("YYYY-MM-DD"),
    time_format: Optional[str] = Query("24h"),
    timezone_preference: Optional[str] = Query("UTC")
):
    sampled_events = get_all_events(limit=5000)
    alerts = get_all_alerts()
    cases_resp = list_cases()
    first_case = cases_resp["cases"][0] if cases_resp.get("cases") else None
    first_alert = get_alert_by_id(alerts[0]["id"]) if alerts else None
    events = _merge_incident_events_with_sample(sampled_events, first_alert)
    notes = []
    if first_case:
        conn = get_db()
        cursor = conn.cursor()
        notes = [dict(n) for n in cursor.execute("SELECT * FROM case_notes WHERE case_id = ?", (first_case["id"],)).fetchall()]
        conn.close()

    stats = get_stats()
    total_db_events = stats.get("total_events", len(events))
    truncated = total_db_events > len(sampled_events)
    try:
        pdf_bytes = generate_pdf_report(
            alert=first_alert,
            case=first_case,
            notes=notes,
            all_events=events,
            all_alerts=alerts,
            stats=stats,
            date_format=date_format or "YYYY-MM-DD",
            time_format=time_format or "24h",
            is_general_report=True,
            validate=True,
        )
    except ReportIntegrityError as exc:
        raise HTTPException(status_code=422, detail={"message": str(exc), "validation": exc.validation_report})
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": 'attachment; filename="TraceX_Cybersecurity_Investigation_Report.pdf"',
            "X-Export-Truncated": str(truncated).lower(),
            "X-Exported-Records": str(len(events)),
            "X-Total-Database-Records": str(total_db_events),
            "X-Report-Validation": "passed",
            "X-Report-SHA256": compute_pdf_sha256(pdf_bytes),
        }
    )

@app.get("/api/reports/pdf/{alert_id}")
def export_pdf_report(
    alert_id: str,
    date_format: Optional[str] = Query("YYYY-MM-DD"),
    time_format: Optional[str] = Query("24h"),
    timezone_preference: Optional[str] = Query("UTC")
):
    alert = get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    case = None
    notes = []
    if alert.get("case_id"):
        conn = get_db()
        cursor = conn.cursor()
        c_row = cursor.execute("SELECT * FROM cases WHERE id = ?", (alert["case_id"],)).fetchone()
        if c_row:
            case = dict(c_row)
            n_rows = cursor.execute("SELECT * FROM case_notes WHERE case_id = ?", (alert["case_id"],)).fetchall()
            notes = [dict(n) for n in n_rows]
        conn.close()

    sampled_events = get_all_events(limit=5000)
    all_events = _merge_incident_events_with_sample(sampled_events, alert)
    all_alerts = get_all_alerts()
    try:
        pdf_bytes = generate_pdf_report(
            alert=alert,
            case=case,
            notes=notes,
            all_events=all_events,
            all_alerts=all_alerts,
            stats=get_stats(),
            date_format=date_format or "YYYY-MM-DD",
            time_format=time_format or "24h",
            validate=True,
        )
    except ReportIntegrityError as exc:
        raise HTTPException(status_code=422, detail={"message": str(exc), "validation": exc.validation_report})
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="TraceX_Report_{alert_id}.pdf"',
            "X-Report-Validation": "passed",
            "X-Report-SHA256": compute_pdf_sha256(pdf_bytes),
        }
    )

@app.get("/api/reports/validate")
def validate_current_report_endpoint(alert_id: Optional[str] = Query(None)):
    sampled_events = get_all_events(limit=5000)
    alerts = get_all_alerts()
    target_alert = get_alert_by_id(alert_id) if alert_id else (get_alert_by_id(alerts[0]["id"]) if alerts else None)
    if alert_id and not target_alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    events = _merge_incident_events_with_sample(sampled_events, target_alert)
    stats = get_stats()
    ctx = prepare_pdf_report_context(
        alert=target_alert,
        all_events=events,
        all_alerts=alerts,
        stats=stats,
        is_general_report=(alert_id is None),
    )
    pdf_bytes = generate_pdf_report(
        alert=target_alert,
        all_events=events,
        all_alerts=alerts,
        stats=stats,
        is_general_report=(alert_id is None),
        validate=False,
    )
    return validate_report_integrity(ctx, pdf_bytes=pdf_bytes, strict=False)

@app.get("/api/reports/csv")
def export_csv_evidence(
    date_format: Optional[str] = Query("YYYY-MM-DD"),
    time_format: Optional[str] = Query("24h"),
    timezone_preference: Optional[str] = Query("UTC")
):
    sampled_events = get_all_events(limit=5000)
    alerts = get_all_alerts()
    first_alert = get_alert_by_id(alerts[0]["id"]) if alerts else None
    events = _merge_incident_events_with_sample(sampled_events, first_alert)
    stats = get_stats()
    total_db_events = stats.get("total_events", len(events))
    truncated = total_db_events > len(sampled_events)
    csv_content = generate_csv_export(
        events,
        date_format=date_format or "YYYY-MM-DD",
        time_format=time_format or "24h"
    )
    return Response(
        content=csv_content,
        media_type="text/csv",
        headers={
            "Content-Disposition": 'attachment; filename="TraceX_Evidence_Export.csv"',
            "X-Export-Truncated": str(truncated).lower(),
            "X-Exported-Records": str(len(events)),
            "X-Total-Database-Records": str(total_db_events),
        }
    )

@app.get("/api/reports/json")
def export_json_evidence(
    date_format: Optional[str] = Query("YYYY-MM-DD"),
    time_format: Optional[str] = Query("24h"),
    timezone_preference: Optional[str] = Query("UTC")
):
    sampled_events = get_all_events(limit=5000)
    alerts = get_all_alerts()
    first_alert = get_alert_by_id(alerts[0]["id"]) if alerts else None
    events = _merge_incident_events_with_sample(sampled_events, first_alert)
    stats = get_stats()
    total_db_events = stats.get("total_events", len(events))
    truncated = total_db_events > len(sampled_events)

    formatted_events = []
    for ev in events:
        ev_copy = dict(ev)
        if ev_copy.get("timestamp"):
            ev_copy["timestamp_formatted"] = _format_timestamp_for_export(
                ev_copy["timestamp"], date_format or "YYYY-MM-DD", time_format or "24h"
            )
        formatted_events.append(ev_copy)

    export_payload = {
        "metadata": {
            "exported_at": _utc_now_iso(),
            "date_format": date_format or "YYYY-MM-DD",
            "time_format": time_format or "24h",
            "timezone": timezone_preference or "UTC",
            "total_records": len(events),
            "total_database_records": total_db_events,
            "truncated": truncated,
            "correlated_alerts": len(alerts)
        },
        "statistics": stats,
        "correlated_alerts": alerts,
        "events": formatted_events
    }
    return Response(
        content=json.dumps(export_payload, indent=2, default=str),
        media_type="application/json",
        headers={
            "Content-Disposition": 'attachment; filename="TraceX_Evidence_Export.json"',
            "X-Export-Truncated": str(truncated).lower(),
            "X-Exported-Records": str(len(events)),
            "X-Total-Database-Records": str(total_db_events),
        }
    )


# -----------------------------------------------------------------------------
# Detection Rules & Sigma Subset Validation Endpoints
# -----------------------------------------------------------------------------
@app.get("/api/rules")
def list_detection_rules():
    rules = get_all_rules()
    return {
        "count": len(rules),
        "rules": rules,
        "diagnostics": LAST_CORRELATION_DIAGNOSTICS,
    }


@app.post("/api/rules/validate")
def validate_or_save_rule(req: RuleValidateRequest):
    try:
        if req.raw_yaml:
            parsed = yaml.safe_load(req.raw_yaml)
        elif req.rule is not None:
            parsed = req.rule
        else:
            raise RuleValidationError("Provide either 'raw_yaml' or 'rule' payload.")

        validated = save_rule(parsed) if req.save else validate_rule_definition(parsed)
        return {"valid": True, "saved": bool(req.save), "rule": validated}
    except (RuleValidationError, yaml.YAMLError) as exc:
        raise HTTPException(status_code=400, detail=f"Rule validation error: {exc}")


@app.post("/api/rules/{rule_id}/toggle")
def toggle_detection_rule(rule_id: str, req: RuleToggleRequest):
    updated = toggle_rule(rule_id, req.enabled)
    if not updated:
        raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found")
    return {"success": True, "rule": updated}


@app.post("/api/correlate")
def rerun_correlation():
    events = get_all_events(limit=250000)
    alerts = run_correlation_engine(events)
    for alert, event_ids in alerts:
        insert_alert(alert, event_ids)
    return {
        "success": True,
        "evaluated_events": len(events),
        "alerts_count": len(alerts),
        "diagnostics": LAST_CORRELATION_DIAGNOSTICS,
    }


# -----------------------------------------------------------------------------
# Modern MITRE ATT&CK STIX 2.1 Coverage & Navigator Endpoints
# -----------------------------------------------------------------------------
@app.get("/api/mitre/versions")
def get_mitre_versions():
    return list_stix_versions()


@app.post("/api/mitre/import")
def import_mitre_stix_endpoint(req: MitreStixImportRequest):
    try:
        res = import_stix_bundle(
            req.bundle,
            version_override=req.version,
            source_name=req.source_name,
            activate=req.activate,
        )
        return {"success": True, **res}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/mitre/versions/{version}/activate")
def activate_mitre_version_endpoint(version: str):
    ok = activate_stix_version(version)
    if not ok:
        raise HTTPException(status_code=404, detail=f"MITRE ATT&CK STIX version '{version}' not found")
    return {"success": True, "active_version": version}


@app.get("/api/mitre/versions/compare")
def compare_mitre_versions_endpoint(
    version_a: str = Query(...),
    version_b: str = Query(...),
):
    try:
        return compare_stix_versions(version_a, version_b)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/mitre/coverage")
def get_mitre_coverage_endpoint(
    version: Optional[str] = Query(None),
    tactic: Optional[str] = Query(None),
    technique: Optional[str] = Query(None),
    platform: Optional[str] = Query(None),
    data_component: Optional[str] = Query(None),
    detection_strategy: Optional[str] = Query(None),
    coverage_state: Optional[str] = Query(None),
    validation_status: Optional[str] = Query(None),
    include_deprecated: bool = Query(False),
):
    events = get_all_events(limit=10000)
    alerts = get_all_alerts()
    rules = get_all_rules()
    report = compute_mitre_coverage(
        events=events,
        alerts=alerts,
        rules=rules,
        include_deprecated_or_revoked=include_deprecated,
        version=version,
    )

    filtered = report["techniques"]
    if tactic and tactic != "ALL":
        tl = tactic.lower()
        filtered = [t for t in filtered if tl in (t.get("tactic") or "").lower() or tl == (t.get("tactic_id") or "").lower()]
    if technique and technique != "ALL":
        teql = technique.lower()
        filtered = [t for t in filtered if teql in t["id"].lower() or teql in (t.get("name") or "").lower()]
    if platform and platform != "ALL":
        pl = platform.lower()
        filtered = [t for t in filtered if any(pl in str(p).lower() for p in (t.get("platforms") or []))]
    if data_component and data_component != "ALL":
        dcl = data_component.lower()
        filtered = [
            t for t in filtered
            if any(dcl in (d["id"] + " " + d["name"]).lower() for d in t.get("required_data_components", []))
        ]
    if detection_strategy and detection_strategy != "ALL":
        dsl = detection_strategy.lower()
        filtered = [
            t for t in filtered
            if any(dsl in (d["id"] + " " + d["name"]).lower() for d in t.get("detection_strategies", []))
        ]
    if coverage_state and coverage_state != "ALL":
        filtered = [t for t in filtered if t.get("coverage_state") == coverage_state]
    if validation_status and validation_status != "ALL":
        filtered = [t for t in filtered if t.get("validation_status") == validation_status]

    report["filtered_count"] = len(filtered)
    report["techniques"] = filtered
    return report


@app.get("/api/mitre/navigator")
def export_mitre_navigator_endpoint(version: Optional[str] = Query(None)):
    events = get_all_events(limit=10000)
    alerts = get_all_alerts()
    rules = get_all_rules()
    report = compute_mitre_coverage(events=events, alerts=alerts, rules=rules, version=version)
    layer = build_navigator_layer(report)
    ver = layer["versions"]["attack"]
    return Response(
        content=json.dumps(layer, indent=2),
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="TraceX_ATTACK_Navigator_v{ver}.json"'
        },
    )
