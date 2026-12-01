import sqlite3
import json
import os
import hashlib
from typing import List, Dict, Any, Optional, Tuple

DB_PATH = os.environ.get("TRACEX_DB_PATH") or os.path.join(os.path.dirname(__file__), "eventlens.db")

def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()
    
    # 1. Events Table (normalized events + preserved raw logs)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS events (
        id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        category TEXT NOT NULL,
        event_type TEXT NOT NULL,
        user TEXT,
        source_ip TEXT,
        dest_ip TEXT,
        host TEXT,
        dest_host TEXT,
        port INTEGER,
        protocol TEXT,
        bytes_out INTEGER DEFAULT 0,
        action TEXT NOT NULL,
        severity_score REAL NOT NULL,
        status TEXT,
        raw_log TEXT NOT NULL,
        metadata_json TEXT
    );
    """)
    
    # 2. Correlated Alerts Table (evidence-first explainable alerts)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS alerts (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        severity TEXT NOT NULL,
        risk_score INTEGER NOT NULL,
        rule_id TEXT NOT NULL,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        primary_user TEXT,
        primary_ip TEXT,
        primary_host TEXT,
        targeted_hosts_json TEXT,
        what_happened TEXT NOT NULL,
        why_correlated TEXT NOT NULL,
        what_remains_uncertain TEXT NOT NULL,
        recommended_actions_json TEXT NOT NULL,
        mitre_tactics_json TEXT NOT NULL,
        status TEXT DEFAULT 'New',
        case_id TEXT,
        created_at TEXT NOT NULL,
        severity_score INTEGER DEFAULT 60,
        confidence TEXT DEFAULT 'Medium',
        confidence_score INTEGER DEFAULT 70,
        priority TEXT DEFAULT 'P3',
        priority_score INTEGER DEFAULT 60,
        priority_breakdown_json TEXT,
        mitre_mappings_json TEXT,
        mitre_version TEXT DEFAULT '16.1',
        assigned_to TEXT DEFAULT 'Unassigned',
        updated_at TEXT
    );
    """)

    # Non-destructive column migrations for existing databases
    for col_sql in (
        "ALTER TABLE alerts ADD COLUMN severity_score INTEGER DEFAULT 60;",
        "ALTER TABLE alerts ADD COLUMN confidence TEXT DEFAULT 'Medium';",
        "ALTER TABLE alerts ADD COLUMN confidence_score INTEGER DEFAULT 70;",
        "ALTER TABLE alerts ADD COLUMN priority TEXT DEFAULT 'P3';",
        "ALTER TABLE alerts ADD COLUMN priority_score INTEGER DEFAULT 60;",
        "ALTER TABLE alerts ADD COLUMN priority_breakdown_json TEXT;",
        "ALTER TABLE alerts ADD COLUMN mitre_mappings_json TEXT;",
        "ALTER TABLE alerts ADD COLUMN mitre_version TEXT DEFAULT '16.1';",
        "ALTER TABLE alerts ADD COLUMN assigned_to TEXT DEFAULT 'Unassigned';",
        "ALTER TABLE alerts ADD COLUMN updated_at TEXT;",
    ):
        try:
            cursor.execute(col_sql)
        except Exception:
            pass
    
    # 3. Alert-Event Association Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS alert_events (
        alert_id TEXT NOT NULL,
        event_id TEXT NOT NULL,
        PRIMARY KEY (alert_id, event_id),
        FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE,
        FOREIGN KEY (event_id) REFERENCES events(id) ON DELETE CASCADE
    );
    """)
    
    # 4. Cases Table (Case Management)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS cases (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        severity TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'Active',
        assigned_to TEXT DEFAULT 'SOC Tier 2 Analyst',
        summary TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    """)
    
    # 5. Case Notes Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS case_notes (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL,
        author TEXT NOT NULL,
        content TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
    );
    """)
    
    # 6. Case Audit Logs Table (immutable audit trail)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS case_audit_logs (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL,
        action TEXT NOT NULL,
        details TEXT,
        performed_by TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        record_hash TEXT,
        prev_hash TEXT,
        FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
    );
    """)

    # Safe idempotent column additions for existing databases
    try:
        cursor.execute("ALTER TABLE case_audit_logs ADD COLUMN record_hash TEXT;")
    except Exception:
        pass
    try:
        cursor.execute("ALTER TABLE case_audit_logs ADD COLUMN prev_hash TEXT;")
    except Exception:
        pass
    
    # 7. Playbook Execution Logs (Simulated responses)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS playbook_executions (
        id TEXT PRIMARY KEY,
        playbook_name TEXT NOT NULL,
        action_name TEXT NOT NULL,
        target TEXT NOT NULL,
        parameters_json TEXT,
        simulation_result TEXT NOT NULL,
        performed_by TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        status TEXT NOT NULL
    );
    """)

    # 7b. Alert Investigation Notes & Audit Trail Tables
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS alert_notes (
        id TEXT PRIMARY KEY,
        alert_id TEXT NOT NULL,
        author TEXT NOT NULL,
        content TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
    );
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS alert_audit_logs (
        id TEXT PRIMARY KEY,
        alert_id TEXT NOT NULL,
        action TEXT NOT NULL,
        details TEXT,
        performed_by TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        record_hash TEXT,
        prev_hash TEXT,
        FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
    );
    """)

    # 7c. Declarative SOC Detection Rules Registry
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS detection_rules (
        rule_id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT,
        rule_type TEXT NOT NULL,
        category TEXT,
        severity TEXT NOT NULL,
        enabled INTEGER DEFAULT 1,
        time_window_minutes INTEGER DEFAULT 15,
        definition_json TEXT NOT NULL,
        mitre_techniques_json TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    """)

    # 7d. Versioned MITRE ATT&CK STIX 2.1 Storage
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS mitre_stix_versions (
        version TEXT PRIMARY KEY,
        spec_version TEXT,
        source_name TEXT,
        object_count INTEGER DEFAULT 0,
        imported_at TEXT NOT NULL,
        is_active INTEGER DEFAULT 0,
        domain TEXT DEFAULT 'enterprise-attack',
        source_url TEXT,
        release_date TEXT,
        checksum TEXT,
        import_status TEXT DEFAULT 'completed',
        counts_json TEXT,
        source_namespace TEXT DEFAULT 'mitre-official'
    );
    """)
    for col_sql in (
        "ALTER TABLE mitre_stix_versions ADD COLUMN domain TEXT DEFAULT 'enterprise-attack';",
        "ALTER TABLE mitre_stix_versions ADD COLUMN source_url TEXT;",
        "ALTER TABLE mitre_stix_versions ADD COLUMN release_date TEXT;",
        "ALTER TABLE mitre_stix_versions ADD COLUMN checksum TEXT;",
        "ALTER TABLE mitre_stix_versions ADD COLUMN import_status TEXT DEFAULT 'completed';",
        "ALTER TABLE mitre_stix_versions ADD COLUMN counts_json TEXT;",
        "ALTER TABLE mitre_stix_versions ADD COLUMN source_namespace TEXT DEFAULT 'mitre-official';",
    ):
        try:
            cursor.execute(col_sql)
        except Exception:
            pass

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS mitre_stix_objects (
        version TEXT NOT NULL,
        stix_id TEXT NOT NULL,
        object_type TEXT NOT NULL,
        external_id TEXT,
        name TEXT,
        description TEXT,
        tactic TEXT,
        tactic_id TEXT,
        revoked INTEGER DEFAULT 0,
        deprecated INTEGER DEFAULT 0,
        modified TEXT,
        raw_json TEXT NOT NULL,
        platforms_json TEXT,
        is_subtechnique INTEGER DEFAULT 0,
        parent_technique_id TEXT,
        source_namespace TEXT DEFAULT 'mitre-official',
        attack_spec_version TEXT,
        PRIMARY KEY (version, stix_id)
    );
    """)
    for col_sql in (
        "ALTER TABLE mitre_stix_objects ADD COLUMN platforms_json TEXT;",
        "ALTER TABLE mitre_stix_objects ADD COLUMN is_subtechnique INTEGER DEFAULT 0;",
        "ALTER TABLE mitre_stix_objects ADD COLUMN parent_technique_id TEXT;",
        "ALTER TABLE mitre_stix_objects ADD COLUMN source_namespace TEXT DEFAULT 'mitre-official';",
        "ALTER TABLE mitre_stix_objects ADD COLUMN attack_spec_version TEXT;",
    ):
        try:
            cursor.execute(col_sql)
        except Exception:
            pass

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS mitre_stix_relationships (
        version TEXT NOT NULL,
        stix_id TEXT NOT NULL,
        relationship_type TEXT NOT NULL,
        source_ref TEXT NOT NULL,
        target_ref TEXT NOT NULL,
        raw_json TEXT NOT NULL,
        source_namespace TEXT DEFAULT 'mitre-official',
        PRIMARY KEY (version, stix_id)
    );
    """)
    try:
        cursor.execute("ALTER TABLE mitre_stix_relationships ADD COLUMN source_namespace TEXT DEFAULT 'mitre-official';")
    except Exception:
        pass

    # 7e. Versioned Historical MITRE Remapping Assessments (non-destructive)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS alert_mitre_assessments (
        id TEXT PRIMARY KEY,
        alert_id TEXT NOT NULL,
        mitre_version TEXT NOT NULL,
        mappings_json TEXT NOT NULL,
        diff_summary_json TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE,
        UNIQUE(alert_id, mitre_version)
    );
    """)

    # 8. Indexes for High-Performance Queries
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_alert_mitre_assessments_alert ON alert_mitre_assessments(alert_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_user ON events(user);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_category ON events(category);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_event_type ON events(event_type);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_cat_ts ON events(category, timestamp);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_user_host_ts ON events(user, host, timestamp);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_host_ts ON events(host, timestamp);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity_score);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_case_id ON alerts(case_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts(created_at);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_prio_sev ON alerts(priority_score DESC, risk_score DESC);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_rule_id ON alerts(rule_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_primary_user ON alerts(primary_user);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_primary_host ON alerts(primary_host);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_alert_events_alert_id ON alert_events(alert_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_alert_events_event_id ON alert_events(event_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_alert_notes_alert_id ON alert_notes(alert_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_alert_audit_logs_alert_id ON alert_audit_logs(alert_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_case_notes_case_id ON case_notes(case_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_case_audit_logs_case_id ON case_audit_logs(case_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_stix_obj_ext ON mitre_stix_objects(version, external_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_stix_obj_type ON mitre_stix_objects(version, object_type);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_stix_obj_ns ON mitre_stix_objects(version, source_namespace);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_stix_rel_refs ON mitre_stix_relationships(version, source_ref, target_ref);")
    
    conn.commit()
    conn.close()

def clear_db():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM alert_events;")
    cursor.execute("DELETE FROM alerts;")
    cursor.execute("DELETE FROM events;")
    cursor.execute("DELETE FROM case_notes;")
    cursor.execute("DELETE FROM case_audit_logs;")
    cursor.execute("DELETE FROM cases;")
    cursor.execute("DELETE FROM playbook_executions;")
    conn.commit()
    conn.close()

def clear_active_telemetry():
    """Clears the active dataset telemetry (events, alerts, and alert_events)
    while strictly preserving saved cases, case notes, detection rules, MITRE STIX data, and historical case audit logs."""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM alert_notes;")
    cursor.execute("DELETE FROM alert_audit_logs;")
    cursor.execute("DELETE FROM alert_events;")
    cursor.execute("DELETE FROM alerts;")
    cursor.execute("DELETE FROM events;")
    conn.commit()
    conn.close()

def event_exists(event_id: str = None, timestamp: str = None, user: str = None, source_ip: str = None, event_type: str = None, action: str = None) -> bool:
    """Checks if an event already exists by ID or by matching core telemetry signature."""
    conn = get_db()
    cursor = conn.cursor()
    if event_id:
        row = cursor.execute("SELECT id FROM events WHERE id = ?", (event_id,)).fetchone()
        if row:
            conn.close()
            return True
    if timestamp and event_type and action:
        row = cursor.execute("""
            SELECT id FROM events 
            WHERE timestamp = ? AND event_type = ? AND action = ? 
            AND (user = ? OR (user IS NULL AND ? IS NULL))
            AND (source_ip = ? OR (source_ip IS NULL AND ? IS NULL))
            LIMIT 1
        """, (timestamp, event_type, action, user, user, source_ip, source_ip)).fetchone()
        if row:
            conn.close()
            return True
    conn.close()
    return False

def filter_new_events(events_list: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], int]:
    """
    Filters out duplicate events against the database using batched queries on a single connection.
    Returns (new_events, duplicates_skipped).
    """
    if not events_list:
        return [], 0
    conn = get_db()
    cursor = conn.cursor()
    try:
        existing_ids = {
            row[0] for row in cursor.execute("SELECT id FROM events").fetchall()
        }
        existing_sigs = {
            (row[0], row[1], row[2], row[3], row[4])
            for row in cursor.execute(
                "SELECT timestamp, event_type, action, user, source_ip FROM events"
            ).fetchall()
        }
    finally:
        conn.close()

    new_events: List[Dict[str, Any]] = []
    skipped = 0
    seen_ids = set(existing_ids)
    seen_sigs = set(existing_sigs)

    for evt in events_list:
        eid = evt.get("id")
        sig = (
            evt.get("timestamp"),
            evt.get("event_type"),
            evt.get("action"),
            evt.get("user"),
            evt.get("source_ip"),
        )
        has_sig = bool(sig[0] and sig[1] and sig[2])
        if (eid and eid in seen_ids) or (has_sig and sig in seen_sigs):
            skipped += 1
        else:
            new_events.append(evt)
            if eid:
                seen_ids.add(eid)
            if has_sig:
                seen_sigs.add(sig)
    return new_events, skipped

def insert_event(evt: Dict[str, Any]):
    conn = get_db()
    cursor = conn.cursor()
    metadata_str = json.dumps(evt.get("metadata", {}))
    try:
        cursor.execute("""
        INSERT INTO events (
            id, timestamp, category, event_type, user, source_ip, dest_ip, host,
            dest_host, port, protocol, bytes_out, action, severity_score, status,
            raw_log, metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            timestamp = excluded.timestamp,
            category = excluded.category,
            event_type = excluded.event_type,
            user = excluded.user,
            source_ip = excluded.source_ip,
            dest_ip = excluded.dest_ip,
            host = excluded.host,
            dest_host = excluded.dest_host,
            port = excluded.port,
            protocol = excluded.protocol,
            bytes_out = excluded.bytes_out,
            action = excluded.action,
            severity_score = excluded.severity_score,
            status = excluded.status,
            raw_log = excluded.raw_log,
            metadata_json = excluded.metadata_json
        """, (
            evt["id"], evt["timestamp"], evt["category"], evt["event_type"],
            evt.get("user"), evt.get("source_ip"), evt.get("dest_ip"), evt.get("host"),
            evt.get("dest_host"), evt.get("port"), evt.get("protocol"), evt.get("bytes_out", 0),
            evt["action"], evt["severity_score"], evt.get("status", "success"),
            evt["raw_log"], metadata_str
        ))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def insert_events_batch(events_list: List[Dict[str, Any]]):
    """Inserts a batch of events within a single atomic transaction."""
    if not events_list:
        return
    conn = get_db()
    cursor = conn.cursor()
    try:
        for evt in events_list:
            metadata_str = json.dumps(evt.get("metadata", {}))
            cursor.execute("""
            INSERT INTO events (
                id, timestamp, category, event_type, user, source_ip, dest_ip, host,
                dest_host, port, protocol, bytes_out, action, severity_score, status,
                raw_log, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                timestamp = excluded.timestamp,
                category = excluded.category,
                event_type = excluded.event_type,
                user = excluded.user,
                source_ip = excluded.source_ip,
                dest_ip = excluded.dest_ip,
                host = excluded.host,
                dest_host = excluded.dest_host,
                port = excluded.port,
                protocol = excluded.protocol,
                bytes_out = excluded.bytes_out,
                action = excluded.action,
                severity_score = excluded.severity_score,
                status = excluded.status,
                raw_log = excluded.raw_log,
                metadata_json = excluded.metadata_json
            """, (
                evt["id"], evt["timestamp"], evt["category"], evt["event_type"],
                evt.get("user"), evt.get("source_ip"), evt.get("dest_ip"), evt.get("host"),
                evt.get("dest_host"), evt.get("port"), evt.get("protocol"), evt.get("bytes_out", 0),
                evt["action"], evt["severity_score"], evt.get("status", "success"),
                evt["raw_log"], metadata_str
            ))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def insert_alert(alert: Dict[str, Any], event_ids: List[str]):
    conn = get_db()
    cursor = conn.cursor()
    try:
        sev_score = alert.get("severity_score")
        if sev_score is None:
            sev_score = alert["risk_score"]
        conf_label = alert.get("confidence", "Medium")
        conf_score = alert.get("confidence_score", 70)
        prio_label = alert.get("priority", "P2" if alert["severity"] in ("Critical", "High") else "P3")
        prio_score = alert.get("priority_score", alert["risk_score"])
        prio_breakdown = alert.get("priority_breakdown") or (alert.get("metadata") or {}).get("risk_assessment", {}).get("priority_breakdown") or {}
        mitre_mappings = alert.get("mitre_mappings") or alert.get("mitre_tactics") or []
        mitre_ver = alert.get("mitre_version", "16.1")
        assigned = alert.get("assigned_to", "Unassigned")
        updated = alert.get("updated_at") or alert["created_at"]

        cursor.execute("""
        INSERT INTO alerts (
            id, title, severity, risk_score, rule_id, first_seen, last_seen,
            primary_user, primary_ip, primary_host, targeted_hosts_json,
            what_happened, why_correlated, what_remains_uncertain,
            recommended_actions_json, mitre_tactics_json, status, case_id, created_at,
            severity_score, confidence, confidence_score, priority, priority_score,
            priority_breakdown_json, mitre_mappings_json, mitre_version, assigned_to, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            title = excluded.title,
            severity = excluded.severity,
            risk_score = excluded.risk_score,
            rule_id = excluded.rule_id,
            first_seen = excluded.first_seen,
            last_seen = excluded.last_seen,
            primary_user = excluded.primary_user,
            primary_ip = excluded.primary_ip,
            primary_host = excluded.primary_host,
            targeted_hosts_json = excluded.targeted_hosts_json,
            what_happened = excluded.what_happened,
            why_correlated = excluded.why_correlated,
            what_remains_uncertain = excluded.what_remains_uncertain,
            recommended_actions_json = excluded.recommended_actions_json,
            mitre_tactics_json = excluded.mitre_tactics_json,
            severity_score = excluded.severity_score,
            confidence = excluded.confidence,
            confidence_score = excluded.confidence_score,
            priority = excluded.priority,
            priority_score = excluded.priority_score,
            priority_breakdown_json = excluded.priority_breakdown_json,
            mitre_mappings_json = excluded.mitre_mappings_json,
            mitre_version = excluded.mitre_version,
            status = COALESCE(alerts.status, excluded.status),
            assigned_to = COALESCE(alerts.assigned_to, excluded.assigned_to),
            case_id = COALESCE(alerts.case_id, excluded.case_id)
        """, (
            alert["id"], alert["title"], alert["severity"], alert["risk_score"], alert["rule_id"],
            alert["first_seen"], alert["last_seen"], alert.get("primary_user"), alert.get("primary_ip"),
            alert.get("primary_host"), json.dumps(alert.get("targeted_hosts", [])),
            alert["what_happened"], alert["why_correlated"], alert["what_remains_uncertain"],
            json.dumps(alert.get("recommended_actions", [])),
            json.dumps(alert.get("mitre_tactics", [])),
            alert.get("status", "New"), alert.get("case_id"), alert["created_at"],
            int(sev_score), conf_label, int(conf_score), prio_label, int(prio_score),
            json.dumps(prio_breakdown), json.dumps(mitre_mappings), mitre_ver, assigned, updated
        ))

        for eid in event_ids:
            cursor.execute("INSERT OR IGNORE INTO alert_events (alert_id, event_id) VALUES (?, ?)", (alert["id"], eid))

        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def get_all_events(limit: int = 1000, category: Optional[str] = None, severity_min: Optional[float] = None, search: Optional[str] = None) -> List[Dict[str, Any]]:
    conn = get_db()
    cursor = conn.cursor()
    query = "SELECT * FROM events WHERE 1=1"
    params = []
    
    if category and category != "ALL":
        query += " AND category = ?"
        params.append(category)
    if severity_min is not None:
        query += " AND severity_score >= ?"
        params.append(severity_min)
    if search:
        s = f"%{search}%"
        query += " AND (user LIKE ? OR host LIKE ? OR source_ip LIKE ? OR dest_ip LIKE ? OR event_type LIKE ? OR raw_log LIKE ?)"
        params.extend([s, s, s, s, s, s])
        
    query += " ORDER BY timestamp ASC LIMIT ?"
    params.append(limit)
    
    rows = cursor.execute(query, params).fetchall()
    events = []
    for r in rows:
        d = dict(r)
        d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
        events.append(d)
    conn.close()
    return events

def get_events_paginated(
    page: int = 1,
    page_size: int = 50,
    category: Optional[str] = None,
    severity_min: Optional[float] = None,
    search: Optional[str] = None
) -> Tuple[List[Dict[str, Any]], int]:
    conn = get_db()
    cursor = conn.cursor()
    base_where = " WHERE 1=1"
    params = []
    
    if category and category != "ALL":
        base_where += " AND category = ?"
        params.append(category)
    if severity_min is not None:
        base_where += " AND severity_score >= ?"
        params.append(severity_min)
    if search:
        s = f"%{search}%"
        base_where += " AND (user LIKE ? OR host LIKE ? OR source_ip LIKE ? OR dest_ip LIKE ? OR event_type LIKE ? OR raw_log LIKE ?)"
        params.extend([s, s, s, s, s, s])
        
    total_count = cursor.execute(f"SELECT COUNT(*) FROM events{base_where}", params).fetchone()[0]
    
    offset = max(0, (page - 1) * page_size)
    query_params = list(params) + [page_size, offset]
    rows = cursor.execute(f"SELECT * FROM events{base_where} ORDER BY timestamp ASC LIMIT ? OFFSET ?", query_params).fetchall()
    
    events = []
    for r in rows:
        d = dict(r)
        d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
        events.append(d)
        
    conn.close()
    return events, total_count

DETECTION_ALERT_THRESHOLD = float(os.getenv("DETECTION_ALERT_THRESHOLD", "8.0"))

def get_stats_aggregated() -> Dict[str, Any]:
    conn = get_db()
    cursor = conn.cursor()
    
    total_events = cursor.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    detection_alerts = cursor.execute("""
        SELECT COUNT(*) FROM events 
        WHERE severity_score >= ?
    """, (DETECTION_ALERT_THRESHOLD,)).fetchone()[0]
    
    normal_events = cursor.execute("""
        SELECT COUNT(*) FROM events 
        WHERE severity_score < 4.0 AND (status IS NULL OR status != 'failure') AND action NOT LIKE '%fail%'
    """).fetchone()[0]
    
    total_alerts = cursor.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    elevated_or_failed_events = cursor.execute("""
        SELECT COUNT(*) FROM events
        WHERE severity_score >= 4.0 OR status = 'failure' OR action LIKE '%fail%'
    """).fetchone()[0]
    alerts_requiring_review = cursor.execute("""
        SELECT COUNT(*) FROM alerts WHERE status IN ('New', 'Triaged', 'Investigating', 'Active', 'In Progress')
    """).fetchone()[0]
    high_concern_patterns = cursor.execute("""
        SELECT COUNT(*) FROM alerts WHERE severity IN ('Critical', 'High')
    """).fetchone()[0]

    db_range_row = cursor.execute("SELECT MIN(timestamp) as min_ts, MAX(timestamp) as max_ts FROM events").fetchone()
    rule_counts = {
        r["rule_id"]: r["cnt"]
        for r in cursor.execute("SELECT rule_id, COUNT(*) as cnt FROM alerts GROUP BY rule_id").fetchall()
    }
    
    category_counts = {"AUTHENTICATION": 0, "SYSTEM": 0, "NETWORK": 0}
    cat_rows = cursor.execute("SELECT category, COUNT(*) as cnt FROM events GROUP BY category").fetchall()
    for r in cat_rows:
        cat = r["category"]
        category_counts[cat] = r["cnt"]
            
    severity_distribution = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    sev_rows = cursor.execute("SELECT severity, COUNT(*) as cnt FROM alerts GROUP BY severity").fetchall()
    for r in sev_rows:
        sev = r["severity"]
        severity_distribution[sev] = r["cnt"]
            
    conn.close()
    return {
        "total_events": total_events,
        "total_records": total_events,
        "detection_alerts": detection_alerts,
        "detection_alert_threshold": DETECTION_ALERT_THRESHOLD,
        "elevated_or_failed_events": elevated_or_failed_events,
        "correlated_alerts": total_alerts,
        "correlated_alerts_by_rule": rule_counts,
        "db_time_range": {
            "first_seen": db_range_row["min_ts"] if db_range_row else None,
            "last_seen": db_range_row["max_ts"] if db_range_row else None,
        },
        "counter_definitions": {
            "detection_alerts": f"Global single-event high-severity triggers (events.severity_score >= {DETECTION_ALERT_THRESHOLD})",
            "elevated_or_failed_events": "Global events with severity_score >= 4.0, status = 'failure', or failure action",
            "correlated_alerts": "Total multi-event rule-correlated alert records in alerts table",
        },
        "validation_errors": 0,
        "alerts_requiring_review": alerts_requiring_review,
        "high_concern_patterns": high_concern_patterns,
        "normal_events": normal_events,
        "category_counts": category_counts,
        "severity_distribution": severity_distribution,
        "total_alerts": total_alerts
    }

def get_event_by_id(event_id: str) -> Optional[Dict[str, Any]]:
    conn = get_db()
    cursor = conn.cursor()
    row = cursor.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
    return d

def _deserialize_alert_row(r: sqlite3.Row) -> Dict[str, Any]:
    d = dict(r)
    d["targeted_hosts"] = json.loads(d.pop("targeted_hosts_json") or "[]")
    d["recommended_actions"] = json.loads(d.pop("recommended_actions_json") or "[]")
    d["mitre_tactics"] = json.loads(d.pop("mitre_tactics_json") or "[]")
    d["priority_breakdown"] = json.loads(d.pop("priority_breakdown_json", None) or "{}")
    mm = json.loads(d.pop("mitre_mappings_json", None) or "[]")
    d["mitre_mappings"] = mm if mm else d["mitre_tactics"]
    d["severity_score"] = d.get("severity_score") if d.get("severity_score") is not None else d.get("risk_score", 60)
    d["confidence"] = d.get("confidence") or "Medium"
    d["confidence_score"] = d.get("confidence_score") if d.get("confidence_score") is not None else 70
    d["priority"] = d.get("priority") or ("P1" if d.get("risk_score", 0) >= 85 else ("P2" if d.get("risk_score", 0) >= 70 else "P3"))
    d["priority_score"] = d.get("priority_score") if d.get("priority_score") is not None else d.get("risk_score", 60)
    d["mitre_version"] = d.get("mitre_version") or "20.1"
    d["assigned_to"] = d.get("assigned_to") or "Unassigned"
    return d


def get_all_alerts() -> List[Dict[str, Any]]:
    conn = get_db()
    cursor = conn.cursor()
    try:
        rows = cursor.execute("SELECT * FROM alerts ORDER BY priority_score DESC, risk_score DESC, first_seen ASC").fetchall()
        ae_rows = cursor.execute("SELECT alert_id, event_id FROM alert_events").fetchall()
        events_by_alert: Dict[str, List[str]] = {}
        for ae in ae_rows:
            events_by_alert.setdefault(ae["alert_id"], []).append(ae["event_id"])

        alerts = []
        for r in rows:
            d = _deserialize_alert_row(r)
            d["supporting_event_ids"] = events_by_alert.get(d["id"], [])
            alerts.append(d)
        return alerts
    finally:
        conn.close()


def get_related_alerts_for_alert(cursor: sqlite3.Cursor, alert_row: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Finds related alerts sharing primary_user or primary_host (never IP alone)."""
    aid = alert_row["id"]
    usr = alert_row.get("primary_user")
    hst = alert_row.get("primary_host")
    if not usr and not hst:
        return []
    clauses = []
    params: List[Any] = [aid]
    if usr:
        clauses.append("primary_user = ?")
        params.append(usr)
    if hst:
        clauses.append("primary_host = ?")
        params.append(hst)
    sql = f"SELECT id, title, severity, risk_score, priority, priority_score, rule_id, primary_user, primary_host, status, first_seen FROM alerts WHERE id != ? AND ({' OR '.join(clauses)}) ORDER BY priority_score DESC LIMIT 10"
    rows = cursor.execute(sql, params).fetchall()
    out = []
    for r in rows:
        item = dict(r)
        reasons = []
        if usr and item.get("primary_user") == usr:
            reasons.append(f"shared user '{usr}'")
        if hst and item.get("primary_host") == hst:
            reasons.append(f"shared host '{hst}'")
        item["relation_basis"] = f"Correlated via {' and '.join(reasons)}"
        out.append(item)
    return out


def get_alert_by_id(alert_id: str) -> Optional[Dict[str, Any]]:
    conn = get_db()
    cursor = conn.cursor()
    row = cursor.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if not row:
        conn.close()
        return None
    d = _deserialize_alert_row(row)

    # fetch supporting events fully
    ev_rows = cursor.execute("""
    SELECT e.* FROM events e
    JOIN alert_events ae ON e.id = ae.event_id
    WHERE ae.alert_id = ?
    ORDER BY e.timestamp ASC
    """, (alert_id,)).fetchall()

    supporting_events = []
    for ev in ev_rows:
        ed = dict(ev)
        ed["metadata"] = json.loads(ed.pop("metadata_json") or "{}")
        supporting_events.append(ed)

    d["supporting_events"] = supporting_events
    d["supporting_event_ids"] = [e["id"] for e in supporting_events]
    d["notes"] = [
        dict(n) for n in cursor.execute(
            "SELECT * FROM alert_notes WHERE alert_id = ? ORDER BY created_at DESC", (alert_id,)
        ).fetchall()
    ]
    d["audit_logs"] = [
        dict(a) for a in cursor.execute(
            "SELECT * FROM alert_audit_logs WHERE alert_id = ? ORDER BY timestamp DESC", (alert_id,)
        ).fetchall()
    ]
    d["related_alerts"] = get_related_alerts_for_alert(cursor, d)
    if _table_exists_cursor(cursor, "alert_mitre_assessments"):
        assess_rows = cursor.execute(
            "SELECT * FROM alert_mitre_assessments WHERE alert_id = ? ORDER BY created_at ASC",
            (alert_id,),
        ).fetchall()
        d["mitre_assessments"] = [
            {
                "id": ar["id"],
                "alert_id": ar["alert_id"],
                "mitre_version": ar["mitre_version"],
                "mappings": json.loads(ar["mappings_json"] or "[]"),
                "diff_summary": json.loads(ar["diff_summary_json"] or "{}"),
                "created_at": ar["created_at"],
            }
            for ar in assess_rows
        ]
    else:
        d["mitre_assessments"] = []
    conn.close()
    return d


def _table_exists_cursor(cursor: sqlite3.Cursor, name: str) -> bool:
    return cursor.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone() is not None


def save_alert_mitre_assessment(
    alert_id: str,
    mitre_version: str,
    mappings: List[Dict[str, Any]],
    diff_summary: Optional[Dict[str, Any]],
    created_at: str,
) -> Dict[str, Any]:
    """
    Stores a separate versioned MITRE ATT&CK assessment for an existing alert
    WITHOUT overwriting alerts.mitre_mappings_json or duplicating the alert row.
    """
    init_db()
    conn = get_db()
    cursor = conn.cursor()
    assess_id = f"AMAP-{hashlib.sha256(f'{alert_id}:{mitre_version}'.encode('utf-8')).hexdigest()[:10].upper()}"
    try:
        cursor.execute(
            """
            INSERT INTO alert_mitre_assessments (id, alert_id, mitre_version, mappings_json, diff_summary_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(alert_id, mitre_version) DO UPDATE SET
                mappings_json = excluded.mappings_json,
                diff_summary_json = excluded.diff_summary_json,
                created_at = excluded.created_at
            """,
            (
                assess_id,
                alert_id,
                mitre_version,
                json.dumps(mappings),
                json.dumps(diff_summary or {}),
                created_at,
            ),
        )
        conn.commit()
        return {
            "id": assess_id,
            "alert_id": alert_id,
            "mitre_version": mitre_version,
            "mappings": mappings,
            "diff_summary": diff_summary or {},
            "created_at": created_at,
        }
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_alert_mitre_assessments(alert_id: str) -> List[Dict[str, Any]]:
    conn = get_db()
    cursor = conn.cursor()
    try:
        if not _table_exists_cursor(cursor, "alert_mitre_assessments"):
            return []
        rows = cursor.execute(
            "SELECT * FROM alert_mitre_assessments WHERE alert_id = ? ORDER BY created_at ASC",
            (alert_id,),
        ).fetchall()
        return [
            {
                "id": r["id"],
                "alert_id": r["alert_id"],
                "mitre_version": r["mitre_version"],
                "mappings": json.loads(r["mappings_json"] or "[]"),
                "diff_summary": json.loads(r["diff_summary_json"] or "{}"),
                "created_at": r["created_at"],
            }
            for r in rows
        ]
    finally:
        conn.close()

def record_case_audit_log(
    case_id: str,
    action: str,
    details: str,
    performed_by: str,
    timestamp: str,
    audit_id: Optional[str] = None
) -> str:
    """
    Appends an audit record to case_audit_logs with SHA-256 hash chaining.
    Ordinary application workflows do not modify or truncate historical records.
    """
    conn = get_db()
    cursor = conn.cursor()
    try:
        # Fetch latest hash for chaining
        prev_row = cursor.execute("""
            SELECT record_hash FROM case_audit_logs 
            WHERE case_id = ? 
            ORDER BY timestamp DESC, id DESC 
            LIMIT 1
        """, (case_id,)).fetchone()

        prev_hash = prev_row["record_hash"] if prev_row and prev_row["record_hash"] else "GENESIS_ROOT"

        import uuid
        log_id = audit_id or f"audit-{uuid.uuid4().hex[:6]}"

        payload = f"{log_id}|{case_id}|{action}|{details}|{performed_by}|{timestamp}|{prev_hash}"
        record_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()

        cursor.execute("""
        INSERT INTO case_audit_logs (
            id, case_id, action, details, performed_by, timestamp, record_hash, prev_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (log_id, case_id, action, details, performed_by, timestamp, record_hash, prev_hash))

        conn.commit()
        return log_id
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


ALLOWED_ALERT_STATUSES = ("New", "Triaged", "Investigating", "Resolved", "Closed")


def record_alert_audit_log(
    alert_id: str,
    action: str,
    details: str,
    performed_by: str,
    timestamp: str,
    audit_id: Optional[str] = None,
) -> str:
    """Appends an audit record to alert_audit_logs with SHA-256 hash chaining."""
    conn = get_db()
    cursor = conn.cursor()
    try:
        prev_row = cursor.execute(
            "SELECT record_hash FROM alert_audit_logs WHERE alert_id = ? ORDER BY timestamp DESC, id DESC LIMIT 1",
            (alert_id,),
        ).fetchone()
        prev_hash = prev_row["record_hash"] if prev_row and prev_row["record_hash"] else "GENESIS_ROOT"

        import uuid
        log_id = audit_id or f"alaud-{uuid.uuid4().hex[:6]}"
        payload = f"{log_id}|{alert_id}|{action}|{details}|{performed_by}|{timestamp}|{prev_hash}"
        record_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        cursor.execute(
            """
            INSERT INTO alert_audit_logs (id, alert_id, action, details, performed_by, timestamp, record_hash, prev_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (log_id, alert_id, action, details, performed_by, timestamp, record_hash, prev_hash),
        )
        conn.commit()
        return log_id
    finally:
        conn.close()


def update_alert_workflow(
    alert_id: str,
    timestamp: str,
    status: Optional[str] = None,
    assigned_to: Optional[str] = None,
    note: Optional[str] = None,
    author: str = "SOC Tier 2 Analyst",
    case_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Updates alert investigation lifecycle status/assignment/notes and appends chained audit logs."""
    conn = get_db()
    cursor = conn.cursor()
    import uuid
    try:
        row = cursor.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return None

        audit_events: List[Tuple[str, str]] = []
        if status:
            if status not in ALLOWED_ALERT_STATUSES:
                raise ValueError(f"Unsupported alert status '{status}'. Allowed: {ALLOWED_ALERT_STATUSES}")
            cursor.execute("UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?", (status, timestamp, alert_id))
            audit_events.append(("STATUS_CHANGED", f"Alert status transitioned from '{row['status']}' to '{status}'"))

        if assigned_to is not None:
            cursor.execute("UPDATE alerts SET assigned_to = ?, updated_at = ? WHERE id = ?", (assigned_to, timestamp, alert_id))
            audit_events.append(("ASSIGNED", f"Alert assigned to '{assigned_to}'"))

        if case_id is not None:
            cursor.execute("UPDATE alerts SET case_id = ?, updated_at = ? WHERE id = ?", (case_id, timestamp, alert_id))
            audit_events.append(("CASE_LINKED", f"Alert linked to investigation case {case_id}"))

        if note and note.strip():
            note_id = f"alnote-{uuid.uuid4().hex[:6]}"
            cursor.execute(
                "INSERT INTO alert_notes (id, alert_id, author, content, created_at) VALUES (?, ?, ?, ?, ?)",
                (note_id, alert_id, author, note.strip(), timestamp),
            )
            audit_events.append(("NOTE_ADDED", f"Analyst note recorded: {note.strip()[:60]}"))

        conn.commit()
    finally:
        conn.close()

    for act, det in audit_events:
        record_alert_audit_log(alert_id=alert_id, action=act, details=det, performed_by=author, timestamp=timestamp)

    return get_alert_by_id(alert_id)

