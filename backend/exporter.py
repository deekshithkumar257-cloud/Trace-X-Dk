import io
import os
import csv
import html
import json
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, PageBreak, KeepTogether
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas


def _resolve_mono_font_name() -> str:
    """Registers a Unicode-capable monospace TrueType font when available; falls back to Courier."""
    candidates = (
        r"C:\Windows\Fonts\consola.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    )
    for path in candidates:
        if os.path.exists(path):
            try:
                if "TraceXMono" not in pdfmetrics.getRegisteredFontNames():
                    pdfmetrics.registerFont(TTFont("TraceXMono", path))
                return "TraceXMono"
            except Exception:
                continue
    return "Courier"


MONO_FONT_NAME = _resolve_mono_font_name()

from mitre import ETHICAL_DISCLAIMER
from mitre_stix import (
    LATEST_OFFICIAL_ATTACK_VERSION,
    LATEST_OFFICIAL_RELEASE_DATE,
    OFFICIAL_ENTERPRISE_COUNTS_V20_1,
    check_mitre_version_status,
    is_valid_attack_version,
    load_stix_model,
    map_detection_to_mitre,
)
from prioritizer import evaluate_alert_prioritization
from report_validator import (
    SYNTHETIC_BANNER,
    analyze_raw_vs_normalized_provenance,
    build_evidence_grounded_correlation_explanation,
    build_evidence_traceability,
    build_network_and_host_context,
    compute_context_sha256,
    detect_synthetic_telemetry,
    normalize_mitre_sufficiency,
    reconcile_report_counters,
    validate_report_integrity,
)


class NumberedCanvas(canvas.Canvas):
    """
    Two-pass canvas for dynamic total page count (Page X of Y)
    and consistent running headers/footers across A4 portrait pages.
    """
    def __init__(self, *args, **kwargs):
        self._classification_label = kwargs.pop("classification_label", "TLP:AMBER  //  CONFIDENTIAL")
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_page_decorations(self, total_pages):
        page_w, page_h = A4
        margin = 36

        if self._pageNumber > 1:
            hdr_y = page_h - 24
            self.setFont('Helvetica-Bold', 8)
            self.setFillColor(colors.HexColor('#2D353F'))
            self.drawString(margin, hdr_y, "TRACEX")

            self.setFont('Helvetica', 8)
            self.setFillColor(colors.HexColor('#555E69'))
            self.drawString(margin + 42, hdr_y, "•  SOC Forensic Incident Dossier")

            self.setFont('Helvetica-Bold', 7.5)
            self.setFillColor(colors.HexColor('#B45309' if "SYNTHETIC" in self._classification_label else '#555E69'))
            self.drawRightString(page_w - margin, hdr_y, self._classification_label)

            self.setStrokeColor(colors.HexColor('#C7CDD3'))
            self.setLineWidth(0.5)
            self.line(margin, hdr_y - 6, page_w - margin, hdr_y - 6)

        self.setStrokeColor(colors.HexColor('#C7CDD3'))
        self.setLineWidth(0.5)
        self.line(margin, 28, page_w - margin, 28)

        self.setFont('Helvetica-Bold', 8)
        self.setFillColor(colors.HexColor('#0D9488'))
        self.drawString(margin, 16, "TRACEX")

        self.setFont('Helvetica', 8)
        self.setFillColor(colors.HexColor('#555E69'))
        self.drawString(margin + 42, 16, "•  Defensive Telemetry Correlation Platform  •  Preserved Telemetry")

        page_text = f"Page {self._pageNumber} of {total_pages}"
        self.setFont('Helvetica', 8)
        self.setFillColor(colors.HexColor('#555E69'))
        self.drawRightString(page_w - margin, 16, page_text)


def _format_timestamp_for_export(ts_str: Optional[str], date_format: str = "YYYY-MM-DD", time_format: str = "24h") -> str:
    """Apply user-selected date/time formatting to a normalized UTC timestamp."""
    if not ts_str:
        return "Not recorded"
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return ts_str

    if date_format == "DD-MM-YYYY":
        date_part = dt.strftime("%d-%m-%Y")
    elif date_format == "MM-DD-YYYY":
        date_part = dt.strftime("%m-%d-%Y")
    elif date_format == "DD/MM/YYYY":
        date_part = dt.strftime("%d/%m/%Y")
    else:
        date_part = dt.strftime("%Y-%m-%d")

    if time_format == "12h":
        time_part = dt.strftime("%I:%M:%S %p")
    else:
        time_part = dt.strftime("%H:%M:%S")

    return f"{date_part} {time_part} UTC"


def format_ts_utc(ts: Optional[str], date_format: str = "YYYY-MM-DD", time_format: str = "24h") -> str:
    if not ts:
        return "Not recorded"
    return _format_timestamp_for_export(ts, date_format, time_format)


def _wrap_raw_record_html(raw_msg: str, line_len: int = 86) -> str:
    """
    Formats a complete raw telemetry record for ReportLab Paragraph wrapping WITHOUT
    silently dropping or truncating a single character.
    Uses explicit <br/> breaks so extracted PDF text preserves all characters modulo whitespace.
    """
    text = str(raw_msg or "")
    lines: List[str] = []
    # Split long lines cleanly along JSON key boundaries or fixed chunk limits
    for segment in text.splitlines() or [text]:
        cur = segment
        while len(cur) > line_len:
            # Prefer breaking right after ', ' or ' ' within [40, line_len]
            split_at = cur.rfind(", ", 30, line_len + 1)
            if split_at != -1:
                split_at += 2
            else:
                split_at = cur.rfind(" ", 30, line_len + 1)
                if split_at != -1:
                    split_at += 1
                else:
                    split_at = line_len
            lines.append(html.escape(cur[:split_at]))
            cur = cur[split_at:]
        if cur:
            lines.append(html.escape(cur))
    return "<br/>".join(lines) if lines else "Not recorded"


def _resolve_score_info(primary_alert: Dict[str, Any], chronological_events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Verifies or computes Severity, Confidence, and Priority scores using the backend prioritizer,
    returning full calculation methodology, contributing factors, missing telemetry, and asset context.
    """
    rule_id = str(primary_alert.get("rule_id") or "RULE-SEC-002-BRUTE-FORCE")
    has_lateral = bool(primary_alert.get("targeted_hosts")) or any(
        str(e.get("category") or "").upper() == "NETWORK" and e.get("port") in (22, 445, 3389, 5985, 5986)
        for e in chronological_events
    )
    primary_user = primary_alert.get("primary_user")
    primary_ip = primary_alert.get("primary_ip")
    primary_host = primary_alert.get("primary_host")
    targeted_hosts = primary_alert.get("targeted_hosts") or []

    missing_entities: List[str] = []
    if not primary_user:
        missing_entities.append("primary user account")
    if not primary_ip:
        missing_entities.append("source IP")
    if not primary_host:
        missing_entities.append("primary host")

    # Estimate default rule parameters consistent with RULE_CONFIGS / rule_engine
    base_risk_map = {"Critical": 90, "High": 75, "Medium": 60, "Low": 35}
    rule_sev = str(primary_alert.get("severity") or "Medium")
    base_risk = base_risk_map.get(rule_sev, 60)
    if "BRUTE-FORCE" in rule_id:
        base_risk = 72
    elif "PIVOT" in rule_id:
        base_risk = 90
    elif "EGRESS" in rule_id:
        base_risk = 80
    elif "PRIVILEGE" in rule_id:
        base_risk = 65

    prio_reliability = 0.92 if "PIVOT" in rule_id else (0.85 if "BRUTE-FORCE" in rule_id else 0.80)

    computed = evaluate_alert_prioritization(
        rule_severity=rule_sev,
        base_risk=base_risk,
        supporting_events=chronological_events,
        rule_id=rule_id,
        has_lateral=has_lateral,
        missing_entities=missing_entities if not primary_alert.get("priority_breakdown") else [],
        primary_host=primary_host,
        targeted_hosts=targeted_hosts,
        rule_reliability=prio_reliability,
    )

    stored_bd = primary_alert.get("priority_breakdown") or {}
    has_new_schema_bd = bool(
        stored_bd
        and stored_bd.get("inputs")
        and stored_bd.get("contributions")
        and stored_bd.get("confidence_breakdown")
        and stored_bd.get("asset_classification")
    )
    historical_recalibrated = False
    legacy_stored_note = None

    if has_new_schema_bd:
        sev_score = int(primary_alert.get("severity_score") or computed["severity_score"])
        conf_score = int(primary_alert.get("confidence_score") or computed["confidence_score"])
        prio_score = int(primary_alert.get("priority_score") or computed["priority_score"])
        conf_label = str(primary_alert.get("confidence") or computed["confidence"])
        prio_label = str(primary_alert.get("priority") or computed["priority"])
        sev_label = str(primary_alert.get("severity") or computed["severity"])
        risk_score = int(primary_alert.get("risk_score") or computed["risk_score"])
        bd = stored_bd

        contribs = bd.get("contributions") or {}
        formula_sum = round(sum(float(v) for v in contribs.values()))
        formula_ok = abs(formula_sum - prio_score) <= 1 if contribs else True
        sev_diff_ok = abs(sev_score - int(round(float((bd.get("inputs") or {}).get("severity", sev_score))))) <= 1
        conf_diff_ok = abs(conf_score - int(round(float((bd.get("inputs") or {}).get("confidence", conf_score))))) <= 1
        matches_prioritizer = formula_ok and sev_diff_ok and conf_diff_ok
        consistency_note = (
            "Verified against stored backend prioritizer breakdown"
            if matches_prioritizer
            else f"Score mismatch: stored priority={prio_score} vs formula sum={formula_sum}"
        )
    else:
        # Either no breakdown stored or legacy pre-refinement breakdown (which counted repeated events as corroboration):
        # Always recalculate using refined prioritizer without altering stored DB rows.
        old_conf = primary_alert.get("confidence_score")
        old_prio = primary_alert.get("priority_score")
        sev_score = computed["severity_score"]
        conf_score = computed["confidence_score"]
        prio_score = computed["priority_score"]
        conf_label = computed["confidence"]
        prio_label = computed["priority"]
        sev_label = computed["severity"]
        risk_score = int(primary_alert.get("risk_score") or computed["risk_score"])
        bd = computed["priority_breakdown"]
        matches_prioritizer = True

        if stored_bd and (old_conf != conf_score or old_prio != prio_score):
            historical_recalibrated = True
            legacy_stored_note = (
                f"Historical DB row retained legacy uncalibrated scores (Conf={old_conf}, Pri={old_prio}); "
                f"recalibrated live to Conf={conf_score}/100 ({conf_label}), Asset={bd.get('asset_classification')}, "
                f"Pri={prio_label} ({prio_score}/100)."
            )
            consistency_note = legacy_stored_note
        elif not stored_bd and primary_alert.get("priority_score") is not None and abs(int(primary_alert["priority_score"]) - computed["priority_score"]) > 3:
            matches_prioritizer = False
            consistency_note = f"Mismatch: alert priority_score={primary_alert['priority_score']} vs prioritizer={computed['priority_score']}"
        else:
            consistency_note = "Computed cleanly from calibrated backend prioritizer"

    # Build explicit missing-information & unavailable asset context disclosures
    missing_notes = list(missing_entities)
    if not bd.get("asset_verified"):
        missing_notes.append("Verified CMDB / asset inventory mapping unavailable")
    if not (bd.get("confidence_breakdown") or {}).get("independent_corroboration_available"):
        missing_notes.append("Independent secondary telemetry source or cross-category corroboration unavailable")
    if not any("mfa" in str(e.get("raw_log") or "").lower() for e in chronological_events):
        missing_notes.append("MFA verification / identity provider session status unavailable")
    if not any((e.get("category") or "").upper() in ("SYSTEM", "PROCESS") for e in chronological_events):
        missing_notes.append("Endpoint EDR process tree telemetry unavailable in incident scope")
    unavailable_asset_context = (
        f"Asset Classification: {bd.get('asset_classification', 'Unknown')}. "
        f"{bd.get('asset_rationale', '')} {bd.get('asset_priority_effect', '')}"
    ).strip()

    return {
        "severity": sev_label,
        "severity_score": sev_score,
        "confidence": conf_label,
        "confidence_score": conf_score,
        "priority": prio_label,
        "priority_score": prio_score,
        "risk_score": risk_score,
        "asset_classification": bd.get("asset_classification", "Unknown"),
        "priority_breakdown": bd,
        "historical_recalibrated": historical_recalibrated,
        "legacy_stored_note": legacy_stored_note,
        "missing_information": missing_notes,
        "unavailable_asset_context": unavailable_asset_context,
        "matches_prioritizer": matches_prioritizer,
        "consistency_note": consistency_note,
    }


def _resolve_mitre_mappings(
    primary_alert: Dict[str, Any],
    chronological_events: List[Dict[str, Any]],
    alert_version: str,
) -> List[Dict[str, Any]]:
    """
    Ensures every MITRE ATT&CK mapping separates Rule, Analytic, Evidence Sufficiency,
    and Incident Mapping statuses cleanly and never labels a technique Validated without evidence.
    """
    raw_items = primary_alert.get("mitre_mappings") or primary_alert.get("mitre_tactics") or []
    if not raw_items:
        return []

    rule_id = str(primary_alert.get("rule_id") or "RULE-UNKNOWN")
    needs_reground = any(
        not (
            m.get("rule_validation_status")
            and m.get("analytic_validation_status")
            and m.get("evidence_sufficiency")
            and (m.get("mapping_status") or m.get("validation_status"))
        )
        for m in raw_items
    )

    if needs_reground and chronological_events:
        cand_ids = [m["id"] for m in raw_items if m.get("id")]
        stix_model = None
        if is_valid_attack_version(alert_version):
            try:
                loaded = load_stix_model(alert_version)
                if loaded.get("techniques"):
                    stix_model = loaded
            except Exception:
                stix_model = None
        if stix_model is None:
            stix_model = load_stix_model()
        mapped = map_detection_to_mitre(
            technique_candidates=cand_ids,
            supporting_events=chronological_events,
            rule_id=rule_id,
            min_events_for_validation=min(2, max(1, len(chronological_events))),
            stix_model=stix_model,
        )
        for item in mapped:
            item["sufficiency_status"] = normalize_mitre_sufficiency(item)
        return mapped

    # Normalize aliases cleanly when already evaluated
    normalized: List[Dict[str, Any]] = []
    for m in raw_items:
        item = dict(m)
        vstat = item.get("mapping_status") or item.get("validation_status") or "Candidate"
        item["validation_status"] = vstat
        item["mapping_status"] = vstat
        item.setdefault("rule_validation_status", f"Rule Triggered ({rule_id})")
        item.setdefault("analytic_validation_status", "Candidate")
        item.setdefault("evidence_sufficiency", "Sufficient" if vstat == "Validated" else ("Partial" if vstat == "Candidate" else "Insufficient"))
        item["sufficiency_status"] = normalize_mitre_sufficiency(item)
        item.setdefault("evidence_sufficiency_detail", item.get("reasoning") or "See supporting Data Components.")
        item.setdefault(
            "validation_evidence",
            f"Rule: {item['rule_validation_status']} | Analytics: {item['analytic_validation_status']} | "
            f"Available DCs: {', '.join(item.get('available_telemetry') or []) or 'None'} | "
            f"Events: {', '.join((item.get('supporting_event_ids') or [])[:10]) or 'None'}",
        )
        normalized.append(item)
    return normalized


def prepare_pdf_report_context(
    alert: Optional[Dict[str, Any]] = None,
    case: Optional[Dict[str, Any]] = None,
    notes: Optional[List[Dict[str, Any]]] = None,
    all_events: Optional[List[Dict[str, Any]]] = None,
    all_alerts: Optional[List[Dict[str, Any]]] = None,
    stats: Optional[Dict[str, Any]] = None,
    date_format: str = "YYYY-MM-DD",
    time_format: str = "24h",
    is_general_report: bool = False,
) -> Dict[str, Any]:
    """Builds the deterministic, validated data context consumed by the PDF renderer & validator."""
    events_list = list(all_events or (alert.get("supporting_events", []) if alert else []))
    alerts_list = list(all_alerts or ([alert] if alert else []))
    total_records = len(events_list) if stats is None else stats.get("total_records", stats.get("total_events", len(events_list)))

    if total_records == 0 and not alert:
        return {
            "is_empty_state": True,
            "total_records": 0,
            "events_list": [],
            "alerts_list": [],
        }

    primary_alert = dict(alert or (alerts_list[0] if alerts_list else {}))
    is_general_summary_no_alert = (not alert) and (len(alerts_list) == 0)

    # Merge incident-linked events completely so NO supporting event is omitted by DB sampling caps
    events_by_id = {e["id"]: e for e in events_list if e.get("id")}
    supporting_map: Dict[str, Dict[str, Any]] = {}
    for e in (primary_alert.get("supporting_events") or []):
        if e.get("id"):
            supporting_map[e["id"]] = e
    for eid in (primary_alert.get("supporting_event_ids") or []):
        if eid not in supporting_map and eid in events_by_id:
            supporting_map[eid] = events_by_id[eid]

    if supporting_map:
        supporting_events = list(supporting_map.values())
    elif is_general_summary_no_alert:
        supporting_events = events_list
    else:
        supporting_events = list(primary_alert.get("supporting_events") or events_list)

    chronological_events = sorted(supporting_events, key=lambda x: (x.get("timestamp") or "", str(x.get("id") or "")))
    timeline_events = list(chronological_events)
    raw_evidence_events = list(chronological_events)

    counters = reconcile_report_counters(
        primary_alert=primary_alert,
        supporting_events=chronological_events,
        events_list=events_list,
        alerts_list=alerts_list,
        stats=stats,
    )
    synthetic_info = detect_synthetic_telemetry(
        chronological_events or events_list,
        alert=primary_alert,
        stats=stats,
    )
    alert_mitre_ver = primary_alert.get("mitre_version")
    mitre_version_status = check_mitre_version_status(alert_mitre_ver)
    mitre_items = _resolve_mitre_mappings(
        primary_alert,
        chronological_events,
        alert_mitre_ver or mitre_version_status["active_version"],
    )
    try:
        active_stix = load_stix_model()
        imp_counts = {
            "techniques": len(active_stix.get("techniques") or {}),
            "detection_strategies": len(active_stix.get("detection_strategies") or []),
            "analytics": len(active_stix.get("analytics") or []),
            "data_components": len(active_stix.get("data_components") or []),
        }
        mitre_coverage_scope = {
            "active_version": active_stix.get("version") or mitre_version_status["active_version"],
            "is_partial": imp_counts["techniques"] < OFFICIAL_ENTERPRISE_COUNTS_V20_1["techniques"],
            "imported": imp_counts,
            "official_reference": OFFICIAL_ENTERPRISE_COUNTS_V20_1,
        }
    except Exception:
        mitre_coverage_scope = None
    network_ctx = build_network_and_host_context(primary_alert, chronological_events)
    correlation_info = build_evidence_grounded_correlation_explanation(primary_alert, chronological_events)
    score_info = _resolve_score_info(primary_alert, chronological_events)
    provenance_rows = analyze_raw_vs_normalized_provenance(chronological_events)
    evidence_traceability = build_evidence_traceability(
        primary_alert=primary_alert,
        supporting_events=chronological_events,
        network_ctx=network_ctx,
        correlation_info=correlation_info,
        mitre_items=mitre_items,
        score_info=score_info,
        provenance_rows=provenance_rows,
    )

    ctx_payload = {
        "is_empty_state": False,
        "is_general_report": is_general_report,
        "is_general_summary_no_alert": is_general_summary_no_alert,
        "primary_alert": primary_alert,
        "case": case,
        "notes": notes or [],
        "events_pool": events_list,
        "alerts_list": alerts_list,
        "chronological_events": chronological_events,
        "timeline_events": timeline_events,
        "raw_evidence_events": raw_evidence_events,
        "counters": counters,
        "synthetic_info": synthetic_info,
        "mitre_version_status": mitre_version_status,
        "mitre_coverage_scope": mitre_coverage_scope,
        "mitre_items": mitre_items,
        "network_context": network_ctx,
        "correlation_info": correlation_info,
        "score_info": score_info,
        "provenance_rows": provenance_rows,
        "evidence_traceability": evidence_traceability,
        "date_format": date_format,
        "time_format": time_format,
    }
    ctx_payload["context_sha256"] = compute_context_sha256(ctx_payload)
    return ctx_payload


def generate_pdf_report(
    alert: Optional[Dict[str, Any]] = None,
    case: Optional[Dict[str, Any]] = None,
    notes: Optional[List[Dict[str, Any]]] = None,
    all_events: Optional[List[Dict[str, Any]]] = None,
    all_alerts: Optional[List[Dict[str, Any]]] = None,
    stats: Optional[Dict[str, Any]] = None,
    date_format: str = "YYYY-MM-DD",
    time_format: str = "24h",
    is_general_report: bool = False,
    validate: bool = True,
) -> bytes:
    ctx = prepare_pdf_report_context(
        alert=alert,
        case=case,
        notes=notes,
        all_events=all_events,
        all_alerts=all_alerts,
        stats=stats,
        date_format=date_format,
        time_format=time_format,
        is_general_report=is_general_report,
    )

    if validate:
        validate_report_integrity(ctx, pdf_bytes=None, strict=True)

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=36,
        leftMargin=36,
        topMargin=42,
        bottomMargin=40,
        pageCompression=0,
    )

    styles = getSampleStyleSheet()
    h1_style = ParagraphStyle('DocH1', parent=styles['Heading1'], fontName='Helvetica-Bold', fontSize=20, leading=24, textColor=colors.HexColor('#2D353F'), spaceAfter=0)
    subtitle_style = ParagraphStyle('DocSub', parent=styles['Normal'], fontName='Helvetica', fontSize=8.5, leading=11.5, textColor=colors.HexColor('#46515C'))
    h2_style = ParagraphStyle('DocH2', parent=styles['Heading2'], fontName='Helvetica-Bold', fontSize=13, leading=16, textColor=colors.HexColor('#2D353F'), spaceBefore=8, spaceAfter=4, keepWithNext=True)
    h3_style = ParagraphStyle('DocH3', parent=styles['Heading3'], fontName='Helvetica-Bold', fontSize=10.5, leading=13.5, textColor=colors.HexColor('#46515C'), spaceBefore=6, spaceAfter=3, keepWithNext=True)
    body_style = ParagraphStyle('DocBody', parent=styles['Normal'], fontName='Helvetica', fontSize=9.5, leading=13.2, textColor=colors.HexColor('#334155'))
    mono_style = ParagraphStyle('DocMono', parent=styles['Normal'], fontName=MONO_FONT_NAME, fontSize=7.8, leading=10.2, textColor=colors.HexColor('#0F172A'))
    meta_label = ParagraphStyle('DocMetaLabel', parent=styles['Normal'], fontName='Helvetica-Bold', fontSize=8.0, leading=10.5, textColor=colors.HexColor('#475569'))
    meta_val = ParagraphStyle('DocMetaVal', parent=styles['Normal'], fontName='Helvetica', fontSize=8.8, leading=11.5, textColor=colors.HexColor('#2D353F'))
    th_style = ParagraphStyle('DocTH', parent=styles['Normal'], fontName='Helvetica-Bold', fontSize=8.5, leading=11.0, textColor=colors.HexColor('#2D353F'))
    td_style = ParagraphStyle('DocTD', parent=styles['Normal'], fontName='Helvetica', fontSize=8.5, leading=11.2, textColor=colors.HexColor('#1E293B'))
    disclaimer_style = ParagraphStyle('DocDisclaimer', parent=styles['Normal'], fontName='Helvetica-Oblique', fontSize=8.0, leading=10.5, textColor=colors.HexColor('#555E69'))
    callout_style = ParagraphStyle('DocCallout', parent=styles['Normal'], fontName='Helvetica', fontSize=9.0, leading=12.5, textColor=colors.HexColor('#1E293B'))

    elements = []
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    CONTENT_W = 511

    # =========================================================================
    # EMPTY STATE REPORT
    # =========================================================================
    if ctx["is_empty_state"]:
        hdr_data = [[
            Paragraph("<b>TRACEX</b><br/><font size=9 color='#0D9488'><b>CYBERSECURITY INVESTIGATION ENGINE • FORENSIC AUDIT</b></font>", h1_style),
            Paragraph(f"<b>REPORT:</b> TraceX Empty Investigation State<br/><b>GENERATED:</b> {now_str}<br/><b>CLASSIFICATION:</b> TLP:AMBER — INTERNAL SOC USE ONLY", subtitle_style),
        ]]
        hdr_tbl = Table(hdr_data, colWidths=[281, 230])
        hdr_tbl.setStyle(TableStyle([('VALIGN', (0, 0), (-1, -1), 'TOP'), ('PADDING', (0, 0), (-1, -1), 0)]))
        elements.append(hdr_tbl)
        elements.append(Spacer(1, 4))
        elements.append(HRFlowable(width="100%", thickness=1.0, color=colors.HexColor('#0D9488'), spaceBefore=2, spaceAfter=10))

        elements.append(Paragraph("<b>Investigation Engine Status: Ready (Clean State)</b>", h2_style))
        elements.append(Paragraph(
            "No telemetry logs or attack datasets have been ingested into the TraceX correlation pipeline during this session. "
            "All detection counters, correlation graph topologies, and forensic timelines remain at zero. "
            "No synthetic anomalies or speculative incident records have been fabricated.",
            body_style,
        ))
        elements.append(Spacer(1, 10))

        zero_tbl = Table([
            [Paragraph("<b>PROCESSED RECORDS</b>", meta_label), Paragraph("<b>DETECTION ALERTS (&gt;=8.0)</b>", meta_label), Paragraph("<b>CORRELATED ALERTS</b>", meta_label), Paragraph("<b>VALIDATION ERRORS</b>", meta_label)],
            [Paragraph("<font size=12 color='#2D353F'><b>0</b></font>", meta_val), Paragraph("<font size=12 color='#2D353F'><b>0</b></font>", meta_val), Paragraph("<font size=12 color='#2D353F'><b>0</b></font>", meta_val), Paragraph("<font size=12 color='#16A34A'><b>0</b></font>", meta_val)],
        ], colWidths=[128, 128, 128, 127])
        zero_tbl.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F4F6F8')),
            ('BOX', (0, 0), (-1, -1), 0.6, colors.HexColor('#C7CDD3')),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#DDE2E7')),
            ('PADDING', (0, 0), (-1, -1), 6),
        ]))
        elements.append(zero_tbl)
        elements.append(Spacer(1, 14))
        elements.append(Paragraph(f"<i>{html.escape(ETHICAL_DISCLAIMER)}</i>", disclaimer_style))
        elements.append(Spacer(1, 5))
        elements.append(Paragraph("<b>AUDIT NOTICE:</b> Generated from local SQLite telemetry records. Findings represent correlation hypotheses requiring human analyst corroboration.", disclaimer_style))

        doc.build(elements, canvasmaker=NumberedCanvas)
        buffer.seek(0)
        return buffer.getvalue()

    # =========================================================================
    # POPULATED INCIDENT INVESTIGATION DOSSIER (A4 PORTRAIT)
    # =========================================================================
    primary_alert = ctx["primary_alert"]
    chronological_events = ctx["chronological_events"]
    counters = ctx["counters"]
    synth = ctx["synthetic_info"]
    m_ver = ctx["mitre_version_status"]
    mitre_items = ctx["mitre_items"]
    net_ctx = ctx["network_context"]
    corr_info = ctx["correlation_info"]
    score_info = ctx["score_info"]
    events_list = ctx["events_pool"]
    prov_rows = ctx.get("provenance_rows") or []
    claims = ctx.get("evidence_traceability") or []

    first_seen_str = format_ts_utc(primary_alert.get("first_seen") or (chronological_events[0].get("timestamp") if chronological_events else None), date_format, time_format)
    last_seen_str = format_ts_utc(primary_alert.get("last_seen") or (chronological_events[-1].get("timestamp") if chronological_events else None), date_format, time_format)

    alert_id = html.escape(str(primary_alert.get("id") or ("GENERAL-SUMMARY" if ctx["is_general_summary_no_alert"] else "ALT-UNASSIGNED")))
    case_id = html.escape(str((case.get("id") if case else primary_alert.get("case_id")) or "Unassigned"))
    actual_status = html.escape(str((case.get("status") if case else primary_alert.get("status")) or "New").upper())
    classification_hdr = "SYNTHETIC TEST DATA  //  TLP:CLEAR" if synth["is_synthetic"] else "TLP:AMBER  //  CONFIDENTIAL"

    # ── PAGE 1: EXECUTIVE SUMMARY ────────────────────────────────────────────
    header_table = Table([[
        Paragraph("<b>TRACEX</b><br/><font size=9 color='#0D9488'><b>CYBERSECURITY INCIDENT INVESTIGATION DOSSIER</b></font>", h1_style),
        Paragraph(
            f"<b>STATUS:</b> {actual_status}  |  <b>TLP:</b> {'SYNTHETIC TEST (TLP:CLEAR)' if synth['is_synthetic'] else 'TLP:AMBER'}<br/>"
            f"<b>INCIDENT ID:</b> {alert_id}<br/>"
            f"<b>CASE ID:</b> {case_id}  |  <b>TRACEX:</b> v2.5.0<br/>"
            f"<b>GENERATED:</b> {html.escape(now_str)}",
            subtitle_style,
        ),
    ]], colWidths=[268, 243])
    header_table.setStyle(TableStyle([('VALIGN', (0, 0), (-1, -1), 'TOP'), ('PADDING', (0, 0), (-1, -1), 0)]))
    elements.append(header_table)
    elements.append(HRFlowable(width="100%", thickness=1.0, color=colors.HexColor('#0D9488'), spaceBefore=4, spaceAfter=8))

    if synth["is_synthetic"]:
        synth_tbl = Table([[
            Paragraph(
                f"<b><font color='#B9162D'>{html.escape(SYNTHETIC_BANNER)}</font></b><br/>"
                f"Synthetic Indicators Detected: {html.escape('; '.join(synth['indicators']))}. "
                "Do not interpret or present these events as a verified live production compromise.",
                callout_style,
            )
        ]], colWidths=[CONTENT_W])
        synth_tbl.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#FCE8EC')),
            ('BOX', (0, 0), (-1, -1), 1.0, colors.HexColor('#E51B36')),
            ('PADDING', (0, 0), (-1, -1), 6),
        ]))
        elements.append(synth_tbl)
        elements.append(Spacer(1, 7))

    # Separated Incident-Scope vs Global-Database KPI Ribbon
    db_tr = counters["db_time_range"]
    db_window = (
        f"{format_ts_utc(db_tr.get('first_seen'), date_format, time_format)} to "
        f"{format_ts_utc(db_tr.get('last_seen'), date_format, time_format)}"
        if db_tr.get("first_seen") else "Active DB Scope"
    )
    metric_cards = [
        [
            Paragraph("<b>INCIDENT EVENTS</b>", meta_label),
            Paragraph("<b>INCIDENT TRIGGERS (&gt;=8.0)</b>", meta_label),
            Paragraph("<b>GLOBAL DB RECORDS</b>", meta_label),
            Paragraph(f"<b>DB DETECTIONS (&gt;={counters['det_threshold']:.1f}) / CORR. ALERTS</b>", meta_label),
        ],
        [
            Paragraph(
                f"<font size=10 color='#2D353F'><b>{counters['incident_event_count']:,}</b></font> "
                f"<font size=8 color='#475569'>({counters['incident_elevated_or_failed']} fail/elevated)</font>",
                meta_val,
            ),
            Paragraph(
                f"<font size=10 color='#2D353F'><b>{counters['incident_high_sev_triggers']:,}</b></font> "
                f"<font size=8 color='#475569'>(max {counters['incident_max_severity_score']:.1f}/10)</font>",
                meta_val,
            ),
            Paragraph(
                f"<font size=10 color='#2D353F'><b>{counters['global_total_records']:,}</b></font> "
                f"<font size=8 color='#475569'>({counters['global_elevated_or_failed']:,} elevated/fail)</font>",
                meta_val,
            ),
            Paragraph(
                f"<font size=10 color='#B9162D'><b>{counters['global_detection_alerts']:,}</b></font> det / "
                f"<font size=10 color='#B45309'><b>{counters['global_correlated_alerts']:,}</b></font> corr",
                meta_val,
            ),
        ],
    ]
    summary_table = Table(metric_cards, colWidths=[118, 125, 133, 135])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F3F5')),
        ('BACKGROUND', (0, 1), (-1, 1), colors.HexColor('#FFFFFF')),
        ('BOX', (0, 0), (-1, -1), 0.6, colors.HexColor('#C7CDD3')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#DDE2E7')),
        ('PADDING', (0, 0), (-1, -1), 5),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
    ]))
    elements.append(summary_table)
    elements.append(Spacer(1, 5))

    loaded_count = len(events_list)
    g_total = counters["global_total_records"]
    if (is_general_report or not alert) and g_total > loaded_count:
        scope_note = (
            f"<b>EXPORT SCOPE (TRUNCATED GENERAL SAMPLE / INCIDENT COMPLETE):</b> General database view sampled "
            f"{loaded_count:,} of {g_total:,} records (5,000-row query cap, DB window {html.escape(db_window)}); "
            f"100% of {len(chronological_events):,} incident-linked supporting event(s) are preserved below without sampling loss."
        )
    elif g_total > loaded_count:
        scope_note = (
            f"<b>EXPORT SCOPE (INCIDENT COMPLETE / GLOBAL SUMMARY):</b> All {len(chronological_events):,} incident-linked "
            f"supporting event(s) are preserved; global DB sample cap is 5,000 of {g_total:,} records ({html.escape(db_window)})."
        )
    else:
        scope_note = (
            f"<b>EXPORT SCOPE (COMPLETE):</b> All {len(chronological_events):,} incident-linked event(s) and "
            f"{g_total:,} total DB records ({html.escape(db_window)}) are included."
        )
    elements.append(Paragraph(f"{html.escape(counters['reconciliation_note'])}", disclaimer_style))
    elements.append(Spacer(1, 2))
    elements.append(Paragraph(scope_note, disclaimer_style))
    elements.append(Spacer(1, 6))

    # Entity Attribution & Separated Network Context (Auth Targets vs Verified Network Destinations vs Loopback)
    risk_score = score_info["risk_score"]
    risk_color = '#B9162D' if risk_score >= 70 else ('#B45309' if risk_score >= 40 else '#16A34A')
    safe_title = html.escape(str(primary_alert.get('title') or 'TraceX Telemetry Investigation Summary'))
    safe_user = html.escape(str(primary_alert.get("primary_user") or "Not specified"))

    src_ip_lines = [html.escape(info["label"]) for info in net_ctx["source_ips"][:5]]
    if len(net_ctx["source_ips"]) > 5:
        src_ip_lines.append(f"... (+{len(net_ctx['source_ips']) - 5} additional distinct IPs)")
    src_ip_display = f"{len(net_ctx['source_ips'])} unique IP(s): " + "; ".join(src_ip_lines) if src_ip_lines else "Not recorded"

    involved_host_display = "; ".join(
        f"{html.escape(h['host'])} [{html.escape(h['classification'])}]"
        for h in net_ctx["involved_hosts"] if h.get("host")
    ) or "Not specified"

    auth_targets_list = net_ctx.get("authentication_targets") or []
    auth_targets_display = "; ".join(
        f"{html.escape(str(t.get('host') or 'auth-host'))}"
        + (f" ({html.escape(str(t['ip']))})" if t.get("ip") else "")
        + f" [{len(t.get('supporting_event_ids') or [])} auth evts]"
        for t in auth_targets_list
    ) or "None"

    net_dests = net_ctx.get("network_connection_destinations") or []
    if net_dests:
        verified_net_display = "; ".join(
            f"{html.escape(str(d.get('host') or 'endpoint'))} ({html.escape(str(d.get('ip')))}) "
            f"[{', '.join(d.get('protocols') or ['NET'])}:{','.join(str(p) for p in (d.get('ports') or [])) or '*'} | "
            f"{','.join(d.get('supporting_event_ids') or [])}]"
            for d in net_dests
        )
    elif net_ctx["remote_targeted_hosts"]:
        verified_net_display = "; ".join(
            f"{html.escape(h['host'])} [{html.escape(h['classification'])}]"
            for h in net_ctx["remote_targeted_hosts"] if h.get("host")
        )
    else:
        verified_net_display = "0 verified remote network destinations (auth/local events only)"

    loopback_list = net_ctx.get("loopback_ips") or []
    loopback_display = (
        f"{', '.join(html.escape(ip) for ip in loopback_list)} (Local loopback — excluded from remote targets)"
        if loopback_list else "None observed"
    )

    att_ver_str = (
        f"Mapped: v{html.escape(m_ver['alert_version'])} | Active Engine: v{html.escape(m_ver['active_version'])} "
        f"(Latest Official: v{html.escape(LATEST_OFFICIAL_ATTACK_VERSION)}, {LATEST_OFFICIAL_RELEASE_DATE})"
    )
    if m_ver["is_alert_outdated"]:
        att_ver_str += " — <b>OUTDATED MAPPING NOTICE</b>"

    alert_meta_data = [
        [
            Paragraph("<b>Incident Title:</b>", meta_label),
            Paragraph(f"<b>{safe_title}</b>", meta_val),
            Paragraph("<b>Triage Matrix:</b>", meta_label),
            Paragraph(
                f"<font color='{risk_color}'><b>{html.escape(score_info['severity'].upper())} ({score_info['severity_score']}/100)</b></font><br/>"
                f"Conf: <b>{html.escape(score_info['confidence'])} ({score_info['confidence_score']}/100 heuristic)</b><br/>"
                f"Pri: <b>{html.escape(score_info['priority'])} ({score_info['priority_score']}/100)</b>",
                meta_val,
            ),
        ],
        [
            Paragraph("<b>Target Account:</b>", meta_label),
            Paragraph(safe_user, meta_val),
            Paragraph("<b>Observed Source IP(s):</b>", meta_label),
            Paragraph(src_ip_display, meta_val),
        ],
        [
            Paragraph("<b>Origin / Involved Host(s):</b>", meta_label),
            Paragraph(involved_host_display, meta_val),
            Paragraph("<b>Verified Network Targets:</b>", meta_label),
            Paragraph(verified_net_display, meta_val),
        ],
        [
            Paragraph("<b>Auth Target(s):</b>", meta_label),
            Paragraph(auth_targets_display, meta_val),
            Paragraph("<b>Loopback / Excluded:</b>", meta_label),
            Paragraph(loopback_display, meta_val),
        ],
        [
            Paragraph("<b>Observed Window:</b>", meta_label),
            Paragraph(f"{html.escape(first_seen_str)} to {html.escape(last_seen_str)}", meta_val),
            Paragraph("<b>ATT&amp;CK / Gateway:</b>", meta_label),
            Paragraph(
                f"{att_ver_str}<br/><b>Gateway:</b> "
                + ("Verified in telemetry" if net_ctx["vpn_or_nat_verified"] else "Not verified (no gateway/NAT log)"),
                meta_val,
            ),
        ],
    ]
    meta_table = Table(alert_meta_data, colWidths=[85, 170, 90, 166])
    meta_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F8FAFC')),
        ('BOX', (0, 0), (-1, -1), 0.6, colors.HexColor('#C7CDD3')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#DDE2E7')),
        ('PADDING', (0, 0), (-1, -1), 4.5),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
    ]))
    elements.append(meta_table)
    elements.append(Spacer(1, 5))
    elements.append(Paragraph(f"<b>Network Attribution Boundary:</b> {html.escape(net_ctx['ip_attribution_note'])}", disclaimer_style))
    if m_ver["notices"]:
        prefix = "OUTDATED MAPPING NOTICE — ATT&amp;CK Version Notice:" if m_ver["is_alert_outdated"] else "ATT&amp;CK Version Notice:"
        elements.append(Spacer(1, 2))
        elements.append(Paragraph(f"<b>{prefix}</b> {html.escape(' '.join(m_ver['notices']))}", disclaimer_style))
    elements.append(Spacer(1, 6))

    # Section 1: Executive Summary & Evidence-Grounded Rationale
    elements.append(Paragraph("<b>1. Incident Executive Summary &amp; Evidence-Grounded Detection Rationale</b>", h2_style))
    safe_what = html.escape(str(primary_alert.get('what_happened') or corr_info["explanation"]))
    elements.append(Paragraph(safe_what, body_style))
    elements.append(Spacer(1, 5))

    why_table = Table([[
        Paragraph(f"<b>CORRELATION RATIONALE (EVENT-VERIFIED):</b> {html.escape(corr_info['explanation'])}", callout_style)
    ]], colWidths=[CONTENT_W])
    why_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F4F6F8')),
        ('BOX', (0, 0), (-1, -1), 0.6, colors.HexColor('#C7CDD3')),
        ('PADDING', (0, 0), (-1, -1), 6),
    ]))
    elements.append(why_table)
    elements.append(Spacer(1, 5))
    for obs in corr_info["observations"]:
        elements.append(Paragraph(f"• {html.escape(obs)}", body_style))
    elements.append(Spacer(1, 4))
    elements.append(Paragraph(
        f"<b>Evidence Limitations Summary:</b> {html.escape('; '.join(score_info['missing_information']) or 'None identified.')}",
        disclaimer_style,
    ))

    elements.append(PageBreak())

    # ── PAGE 2: MITRE ATT&CK & RISK ANALYSIS ─────────────────────────────────
    elements.append(Paragraph("<b>2. MITRE ATT&amp;CK Framework Mapping, Coverage Scope &amp; Validation Evidence</b>", h2_style))
    cov_scope = ctx.get("mitre_coverage_scope")
    if cov_scope:
        imp = cov_scope["imported"]
        off = cov_scope["official_reference"]
        scope_banner = (
            f"<b>ATT&amp;CK Coverage Scope (v{html.escape(str(cov_scope['active_version']))} — "
            f"{'Partial Enterprise Subgraph' if cov_scope['is_partial'] else 'Complete'}):</b> "
            f"Imported Techniques: <b>{imp['techniques']}/{off['techniques']}</b> | "
            f"Detection Strategies (DET): <b>{imp['detection_strategies']}/{off['detection_strategies']}</b> | "
            f"Analytics (AN): <b>{imp['analytics']}/{off['analytics']}</b> | "
            f"Data Components (DC): <b>{imp['data_components']}/{off['data_components']}</b>. "
            f"{imp['techniques']} technique(s) evaluated locally; {max(0, off['techniques'] - imp['techniques'])} remaining Enterprise techniques are unimported/unassessed. "
            "An ATT&amp;CK mapping documents analytic alignment, not proof of compromise."
        )
        elements.append(Paragraph(scope_banner, disclaimer_style))
        elements.append(Spacer(1, 5))

    if not mitre_items:
        mitre_tbl = Table([
            [Paragraph("<b>Technique</b>", th_style), Paragraph("<b>Tactic</b>", th_style), Paragraph("<b>DET / Analytics / Required DCs</b>", th_style), Paragraph("<b>Telemetry &amp; Validation</b>", th_style), Paragraph("<b>Statuses</b>", th_style)],
            [Paragraph("N/A", td_style), Paragraph("N/A", td_style), Paragraph("No ATT&amp;CK technique linked", td_style), Paragraph("Review raw telemetry below", td_style), Paragraph("Not Mapped", td_style)],
        ], colWidths=[76, 72, 128, 140, 95])
        mitre_tbl.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F3F5')),
            ('BOX', (0, 0), (-1, -1), 0.6, colors.HexColor('#C7CDD3')),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#DDE2E7')),
            ('PADDING', (0, 0), (-1, -1), 5),
        ]))
        elements.append(mitre_tbl)
    else:
        mitre_tbl_data = [[
            Paragraph("<b>Technique &amp; Tactic</b>", th_style),
            Paragraph("<b>Detection Strategy &amp; Analytics</b>", th_style),
            Paragraph("<b>Required vs Available DCs</b>", th_style),
            Paragraph("<b>Supporting IDs &amp; Evidence</b>", th_style),
            Paragraph("<b>Separated Validation Statuses</b>", th_style),
        ]]
        for m in mitre_items:
            tid = html.escape(str(m.get("id", "N/A")))
            tname = html.escape(str(m.get("name", "N/A")))
            tactic = html.escape(str(m.get("tactic", "N/A")))
            dets = m.get("detection_strategies") or []
            det_str = ", ".join(f"{d.get('id')} ({d.get('name', '')})" for d in dets if d.get("id")) or "None in bundle"
            ans = m.get("analytics") or []
            an_lines = [f"{a.get('id')} [{', '.join(a.get('platforms') or ['Any'])}]: {a.get('analytic_status', 'Assessed')}" for a in ans[:4]]
            if len(ans) > 4:
                an_lines.append(f"+{len(ans) - 4} more analytics")
            an_str = "<br/>".join(html.escape(x) for x in an_lines) if an_lines else "None linked"

            req_dc_str = ", ".join(f"{d.get('id')} ({d.get('name')})" for d in (m.get("required_data_components") or [])) or "None"
            avail_str = ", ".join(str(x) for x in (m.get("available_telemetry") or [])) or "None"
            miss_str = ", ".join(str(x) for x in (m.get("missing_telemetry") or [])) or "None"

            supp_ids = m.get("supporting_event_ids") or []
            if len(supp_ids) > 15:
                supp_str = ", ".join(str(eid) for eid in supp_ids[:15]) + f" (+{len(supp_ids) - 15} more; see Sec 4)"
            else:
                supp_str = ", ".join(str(eid) for eid in supp_ids) if supp_ids else "None"
            val_ev_str = str(m.get("validation_evidence") or m.get("reasoning") or "")

            mstat = str(m.get("mapping_status") or m.get("validation_status") or "Candidate")
            std_suff = str(m.get("sufficiency_status") or normalize_mitre_sufficiency(m))
            vcolor = "#16A34A" if mstat == "Validated" else ("#B45309" if mstat == "Candidate" else "#B9162D")
            status_block = (
                f"<b>Mapping:</b> <font color='{vcolor}'><b>{html.escape(mstat)}</b></font><br/>"
                f"<b>Rule:</b> {html.escape(str(m.get('rule_validation_status') or ''))}<br/>"
                f"<b>Analytic:</b> {html.escape(str(m.get('analytic_validation_status') or ''))}<br/>"
                f"<b>Sufficiency:</b> {html.escape(std_suff)}"
            )
            mitre_tbl_data.append([
                Paragraph(f"<b>{tid}</b> — {tname}<br/><font color='#475569'>Tactic: {tactic}</font>", td_style),
                Paragraph(f"<b>DET:</b> {html.escape(det_str)}<br/><b>Analytics:</b><br/>{an_str}", td_style),
                Paragraph(
                    f"<b>Required:</b> {html.escape(req_dc_str)}<br/>"
                    f"<b>Available:</b> {html.escape(avail_str)}<br/>"
                    f"<b>Missing:</b> {html.escape(miss_str)}",
                    td_style,
                ),
                Paragraph(
                    f"<b>Event IDs ({len(supp_ids)}):</b> {html.escape(supp_str)}<br/>"
                    f"<b>Evidence:</b> {html.escape(val_ev_str)}<br/>"
                    f"<b>Gap Detail:</b> {html.escape(str(m.get('evidence_sufficiency_detail') or ''))}",
                    td_style,
                ),
                Paragraph(status_block, td_style),
            ])

        mitre_table = Table(mitre_tbl_data, colWidths=[84, 112, 104, 115, 96], repeatRows=1)
        mitre_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F3F5')),
            ('BOX', (0, 0), (-1, -1), 0.6, colors.HexColor('#C7CDD3')),
            ('LINEBELOW', (0, 0), (-1, 0), 0.8, colors.HexColor('#475569')),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#DDE2E7')),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8FAFC')]),
            ('PADDING', (0, 0), (-1, -1), 4.5),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ]))
        elements.append(mitre_table)
    elements.append(Spacer(1, 8))

    # Section 3: Severity, Confidence & Priority Score Methodology
    elements.append(Paragraph("<b>3. Risk, Confidence &amp; Priority Score Breakdown &amp; Methodology</b>", h2_style))
    bd = score_info["priority_breakdown"]
    inputs = bd.get("inputs") or {}
    contribs = bd.get("contributions") or {}
    weights = bd.get("weights") or {}
    sev_factors = "; ".join(bd.get("severity_factors") or []) or "Standard baseline"
    conf_factors = "; ".join(bd.get("confidence_factors") or []) or "Standard baseline"
    formula_str = bd.get("formula") or "Priority = 0.40*Severity + 0.25*Confidence + 0.15*AssetImportance + 0.10*Recurrence + 0.10*TimeSensitivity"
    contrib_str = ", ".join(
        f"{k}={inputs.get(k, 0)}×{weights.get(k, 0)}->{contribs.get(k, 0)}"
        for k in ("severity", "confidence", "asset_importance", "recurrence", "time_sensitivity")
        if k in contribs
    )
    conf_bd = bd.get("confidence_breakdown") or {}
    conf_formula_str = conf_bd.get("formula") or "RuleBaseline + RepeatedObsCap + IndepSources + IndepCategories + Timestamps + Entities + VerifiedContext"
    conf_scale_str = conf_bd.get("scale") or "0-100 heuristic evidence index (not a calibrated statistical probability)"
    asset_cls = bd.get("asset_classification", "Unknown")
    asset_effect = bd.get("asset_priority_effect", "")
    recal_note = f"<br/><b>Historical Recalibration:</b> {html.escape(score_info['legacy_stored_note'])}" if score_info.get("legacy_stored_note") else ""
    score_tbl = Table([
        [Paragraph("<b>Dimension</b>", th_style), Paragraph("<b>Final Score</b>", th_style), Paragraph("<b>Calculation Method &amp; Contributing Factors</b>", th_style)],
        [Paragraph("<b>Severity (Impact)</b>", td_style), Paragraph(f"<b>{score_info['severity_score']}/100 ({html.escape(score_info['severity'])})</b>", td_style), Paragraph(html.escape(sev_factors), td_style)],
        [
            Paragraph("<b>Confidence (Evidence Index)</b>", td_style),
            Paragraph(f"<b>{score_info['confidence_score']}/100 ({html.escape(score_info['confidence'])})</b><br/><font size='7.5' color='#475569'>Heuristic index (NOT % prob.)</font>", td_style),
            Paragraph(
                f"<b>Scale:</b> {html.escape(conf_scale_str)}<br/>"
                f"<b>Formula:</b> {html.escape(conf_formula_str)}<br/>"
                f"<b>Factors:</b> {html.escape(conf_factors)}",
                td_style,
            ),
        ],
        [
            Paragraph("<b>Asset Importance</b>", td_style),
            Paragraph(f"<b>{inputs.get('asset_importance', 35):.0f}/100</b><br/><font size='7.5' color='#B45309'><b>{html.escape(asset_cls)}</b></font>", td_style),
            Paragraph(
                f"{html.escape(bd.get('asset_rationale', ''))} {html.escape(asset_effect)}",
                td_style,
            ),
        ],
        [Paragraph("<b>Priority (Triage)</b>", td_style), Paragraph(f"<b>{score_info['priority']} ({score_info['priority_score']}/100)</b>", td_style), Paragraph(f"{html.escape(formula_str)}<br/>Contributions: {html.escape(contrib_str or 'Standard')}{recal_note}", td_style)],
        [Paragraph("<b>Missing Information &amp; Asset Context</b>", td_style), Paragraph("<i>Gaps Disclosed</i>", td_style), Paragraph(
            f"<b>Missing Telemetry:</b> {html.escape('; '.join(score_info['missing_information']))}<br/>"
            f"<b>Unavailable Asset Context:</b> {html.escape(score_info['unavailable_asset_context'])}",
            td_style,
        )],
    ], colWidths=[102, 102, 307], repeatRows=1)
    score_tbl.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F3F5')),
        ('BOX', (0, 0), (-1, -1), 0.6, colors.HexColor('#C7CDD3')),
        ('LINEBELOW', (0, 0), (-1, 0), 0.8, colors.HexColor('#475569')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#DDE2E7')),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8FAFC')]),
        ('PADDING', (0, 0), (-1, -1), 4.5),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
    ]))
    elements.append(score_tbl)

    elements.append(PageBreak())

    # ── PAGE 3+: INVESTIGATION TIMELINE, CLAIM TRACEABILITY & SYNTHESIS ──────
    elements.append(Paragraph(f"<b>4. Chronological Forensic Investigation Timeline ({len(chronological_events)} of {len(chronological_events)} Incident Events)</b>", h2_style))

    tl_td_style = ParagraphStyle('TraceXTimelineTd', parent=td_style, fontSize=7.8, leading=10.2)
    tl_th_style = ParagraphStyle('TraceXTimelineTh', parent=th_style, fontSize=8.0, leading=10.5)
    timeline_tbl_data = [[
        Paragraph("<b>Event ID</b>", tl_th_style),
        Paragraph("<b>Time (UTC)</b>", tl_th_style),
        Paragraph("<b>Category</b>", tl_th_style),
        Paragraph("<b>Identity</b>", tl_th_style),
        Paragraph("<b>Host / Target</b>", tl_th_style),
        Paragraph("<b>Action</b>", tl_th_style),
        Paragraph("<b>Risk</b>", tl_th_style),
        Paragraph("<b>Event Type &amp; Source</b>", tl_th_style),
    ]]

    for ev in ctx["timeline_events"]:
        eid_raw = str(ev.get("id") or "-")
        ts_fmt = _format_timestamp_for_export(ev.get("timestamp"), date_format, time_format)
        user_raw = str(ev.get("user") or "-")
        host_raw = str(ev.get("host") or "-")
        if ev.get("dest_host") and ev.get("dest_host") != ev.get("host"):
            host_raw = f"{host_raw} -> {ev.get('dest_host')}"
        act_raw = str(ev.get("action") or ev.get("status") or "-")
        score = float(ev.get("severity_score") or 1.0)
        score_color = '#B9162D' if score >= 7.0 else ('#B45309' if score >= 4.5 else '#16A34A')
        cat_raw = str((ev.get("category") or "SECURITY").upper())
        etype_raw = str((ev.get("event_type") or "").replace("_", " "))
        sip_raw = ev.get("source_ip")
        if sip_raw:
            etype_raw = f"{etype_raw} (src={sip_raw})"

        timeline_tbl_data.append([
            Paragraph(f"<b>{html.escape(eid_raw)}</b>", tl_td_style),
            Paragraph(html.escape(ts_fmt), tl_td_style),
            Paragraph(html.escape(cat_raw), tl_td_style),
            Paragraph(html.escape(user_raw), tl_td_style),
            Paragraph(html.escape(host_raw), tl_td_style),
            Paragraph(html.escape(act_raw), tl_td_style),
            Paragraph(f"<font color='{score_color}'><b>{score:.1f}</b></font>", tl_td_style),
            Paragraph(html.escape(etype_raw), tl_td_style),
        ])

    timeline_table = Table(timeline_tbl_data, colWidths=[68, 64, 75, 54, 84, 50, 30, 86], repeatRows=1)
    timeline_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F3F5')),
        ('BOX', (0, 0), (-1, -1), 0.6, colors.HexColor('#C7CDD3')),
        ('LINEBELOW', (0, 0), (-1, 0), 0.8, colors.HexColor('#475569')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#DDE2E7')),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8FAFC')]),
        ('LEFTPADDING', (0, 0), (-1, -1), 3.0),
        ('RIGHTPADDING', (0, 0), (-1, -1), 3.0),
        ('TOPPADDING', (0, 0), (-1, -1), 4.0),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4.0),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
    ]))
    elements.append(timeline_table)
    elements.append(Spacer(1, 8))

    # Section 5: Evidence-to-Claim Traceability & Raw vs Normalized Provenance
    if claims:
        elements.append(Paragraph("<b>5. Evidence-to-Claim Traceability &amp; Field Provenance</b>", h2_style))
        claim_rows = [[
            Paragraph("<b>Claim</b>", th_style),
            Paragraph("<b>Class / Status</b>", th_style),
            Paragraph("<b>Description &amp; Event IDs</b>", th_style),
            Paragraph("<b>Raw vs Normalized</b>", th_style),
            Paragraph("<b>Missing Evidence / Qualification</b>", th_style),
        ]]
        for c in claims:
            cls_tag = str(c.get("classification") or "UNVERIFIED")
            cls_color = "#16A34A" if cls_tag == "OBSERVED" else ("#0D9488" if cls_tag == "CORRELATED" else "#B45309")
            raw_eids = c.get("supporting_event_ids") or []
            if len(raw_eids) > 12:
                eids_txt = ", ".join(str(x) for x in raw_eids[:12]) + f" (+{len(raw_eids) - 12} more; see Sec 4 & 7)"
            else:
                eids_txt = ", ".join(str(x) for x in raw_eids) or "None"
            claim_rows.append([
                Paragraph(f"<b>{html.escape(str(c.get('claim_id')))}</b>", td_style),
                Paragraph(f"<font color='{cls_color}'><b>{html.escape(cls_tag)}</b></font><br/>{html.escape(str(c.get('validation_status')))}", td_style),
                Paragraph(f"{html.escape(str(c.get('claim_description')))}<br/><font color='#475569'>IDs: {html.escape(eids_txt)}</font>", td_style),
                Paragraph(f"<b>Raw:</b> {html.escape(str(c.get('original_raw_field')))}<br/><b>Norm:</b> {html.escape(str(c.get('normalized_field')))}", td_style),
                Paragraph(f"<b>Missing:</b> {html.escape(str(c.get('missing_evidence')))}<br/><i>{html.escape(str(c.get('qualification')))}</i>", td_style),
            ])
        claim_tbl = Table(claim_rows, colWidths=[42, 84, 153, 116, 116], repeatRows=1)
        claim_tbl.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F3F5')),
            ('BOX', (0, 0), (-1, -1), 0.6, colors.HexColor('#C7CDD3')),
            ('LINEBELOW', (0, 0), (-1, 0), 0.8, colors.HexColor('#475569')),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#DDE2E7')),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8FAFC')]),
            ('LEFTPADDING', (0, 0), (-1, -1), 3.0),
            ('RIGHTPADDING', (0, 0), (-1, -1), 3.0),
            ('TOPPADDING', (0, 0), (-1, -1), 4.0),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4.0),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ]))
        elements.append(claim_tbl)
        elements.append(Spacer(1, 5))

    win_4688 = [p for p in prov_rows if p.get("is_windows_4688")]
    if win_4688:
        notes_4688 = "; ".join(
            f"{p['event_id']}: raw=[{', '.join(p['raw_telemetry_fields'])}], enrichment=[{', '.join(p['correlation_enrichment_fields']) or 'None'}]"
            for p in win_4688
        )
        elements.append(Paragraph(f"<b>Event ID 4688 Provenance Boundary:</b> {html.escape(notes_4688)}", disclaimer_style))
        elements.append(Spacer(1, 5))

    # Section 6: Epistemic Distinctions & Synthesis
    elements.append(Paragraph("<b>6. Correlation Synthesis &amp; Epistemic Distinctions</b>", h2_style))
    safe_rule_id = html.escape(str(primary_alert.get('rule_id') or 'N/A'))
    ip_pat = net_ctx.get("source_ip_pattern") or {}
    if ip_pat.get("unique_ip_count", 0) >= 2:
        uncertain_str = ip_pat.get("uncertainty_note") or str(primary_alert.get('what_remains_uncertain') or '')
    else:
        uncertain_str = str(primary_alert.get('what_remains_uncertain') or ip_pat.get("uncertainty_note") or 'Pending host memory analysis and user presence verification.')
    safe_uncertain = html.escape(uncertain_str)
    hyp_list = ip_pat.get("hypotheses") or []
    needed_list = ip_pat.get("needed_telemetry") or []
    safe_user = html.escape(str(primary_alert.get("primary_user") or "Not specified"))
    safe_summary = html.escape(str(ip_pat.get('summary') or 'Assessed').rstrip('.'))
    safe_hyp_joined = html.escape(' | '.join(hyp_list).rstrip('.'))
    safe_needed_joined = html.escape('; '.join(needed_list).rstrip('.'))
    facts_and_inferences = (
        f"• <b>Observed Facts:</b> Telemetry covers {counters['incident_event_count']} incident event(s) for '{safe_user}' "
        f"involving host(s) [{html.escape(', '.join(h['host'] for h in net_ctx['involved_hosts'] if h.get('host')) or 'unspecified')}] "
        f"and {len(net_ctx['source_ips'])} distinct source IP(s) ({html.escape(first_seen_str)} – {html.escape(last_seen_str)}). "
        f"Source pattern: <i>{safe_summary}.</i><br/>"
        f"• <b>Correlation Inference:</b> Triggered under rule <code>{safe_rule_id}</code> (Priority: <b>{html.escape(score_info['priority'])} {score_info['priority_score']}/100</b>, "
        f"Severity: <b>{score_info['severity_score']}/100</b>, Confidence: <b>{score_info['confidence_score']}/100 heuristic index</b>). {html.escape(corr_info['explanation'])}<br/>"
        f"• <b>Remaining Uncertainties &amp; Plausible Hypotheses:</b> {safe_uncertain}"
        + (f" Hypotheses: {safe_hyp_joined}." if hyp_list else "")
        + (f"<br/>• <b>Distinguishing Telemetry Required:</b> {safe_needed_joined}." if needed_list else "")
    )
    elements.append(Paragraph(facts_and_inferences, body_style))
    elements.append(Spacer(1, 5))

    if ctx["notes"]:
        elements.append(Paragraph("<b>Case Notes &amp; Analyst Log:</b>", h3_style))
        for n in ctx["notes"]:
            author = html.escape(str(n.get("author", "Analyst")))
            created = html.escape(str(n.get("created_at", ""))[:19])
            content_safe = html.escape(str(n.get("content", "")))
            elements.append(Paragraph(f"• <b>{author}</b> ({created}): {content_safe}", body_style))
        elements.append(Spacer(1, 4))

    elements.append(PageBreak())

    # ── PAGE 4+: PRESERVED RAW TELEMETRY AUDIT EVIDENCE ──────────────────────
    elements.append(Paragraph(f"<b>7. Preserved Raw Telemetry Audit Evidence ({len(ctx['raw_evidence_events'])} of {len(ctx['raw_evidence_events'])} Incident Records)</b>", h2_style))
    elements.append(Paragraph(
        "Verbatim raw telemetry strings preserved without truncation. Monospace blocks wrap across lines solely for readability; normalized fields are displayed separately in Section 4.",
        disclaimer_style,
    ))
    elements.append(Spacer(1, 4))

    raw_tbl_data = [[
        Paragraph("<b>Event ID</b>", th_style),
        Paragraph("<b>Timestamp (UTC)</b>", th_style),
        Paragraph("<b>Complete Preserved Telemetry Record (Untruncated)</b>", th_style),
    ]]

    raw_style_cmds = [
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F3F5')),
        ('BOX', (0, 0), (-1, -1), 0.6, colors.HexColor('#C7CDD3')),
        ('LINEBELOW', (0, 0), (-1, 0), 0.8, colors.HexColor('#475569')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#DDE2E7')),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8FAFC')]),
        ('PADDING', (0, 0), (-1, -1), 4.5),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
    ]

    row_cursor = 1
    for ev in ctx["raw_evidence_events"]:
        eid_str = str(ev.get("id") or "EVT")
        ts_full = format_ts_utc(ev.get("timestamp"), date_format, time_format)
        raw_msg = ev.get("raw_log") or f"Event: {ev.get('event_type')}, User: {ev.get('user')}, Host: {ev.get('host')}"
        raw_str = str(raw_msg)
        chunk_limit = 3200
        if len(raw_str) <= chunk_limit:
            raw_tbl_data.append([
                Paragraph(f"<b>{html.escape(eid_str)}</b>", td_style),
                Paragraph(html.escape(ts_full), td_style),
                Paragraph(_wrap_raw_record_html(raw_str, line_len=62), mono_style),
            ])
            raw_style_cmds.append(('NOSPLIT', (0, row_cursor), (-1, row_cursor)))
            row_cursor += 1
        else:
            offset = 0
            part_idx = 1
            while offset < len(raw_str):
                piece = raw_str[offset:offset + chunk_limit]
                lbl = eid_str if part_idx == 1 else f"{eid_str} (part {part_idx})"
                raw_tbl_data.append([
                    Paragraph(f"<b>{html.escape(lbl)}</b>", td_style),
                    Paragraph(html.escape(ts_full), td_style),
                    Paragraph(_wrap_raw_record_html(piece, line_len=62), mono_style),
                ])
                raw_style_cmds.append(('NOSPLIT', (0, row_cursor), (-1, row_cursor)))
                row_cursor += 1
                offset += chunk_limit
                part_idx += 1

    raw_table = Table(raw_tbl_data, colWidths=[90, 90, 331], repeatRows=1)
    raw_table.setStyle(TableStyle(raw_style_cmds))
    elements.append(raw_table)
    elements.append(Spacer(1, 8))

    # ── SECTION 8: RECOMMENDED CONTAINMENT & REMEDIATION ACTIONS ──────────────
    elements.append(Paragraph("<b>8. Recommended Containment &amp; Response Actions</b>", h2_style))
    recs = primary_alert.get("recommended_actions") or [
        f"Contact account holder ({primary_alert.get('primary_user', 'user')}) out-of-band to verify active presence.",
        "Review identity provider / MFA challenge records for concurrent sessions.",
        f"Inspect host logs on {primary_alert.get('primary_host', 'involved host')}.",
    ]
    all_ev_ref = ", ".join(str(e.get("id")) for e in chronological_events[:4] if e.get("id")) or "Incident scope"
    recs_tbl_data = [[
        Paragraph("<b>Pri</b>", th_style),
        Paragraph("<b>Recommended Action</b>", th_style),
        Paragraph("<b>Target Entity</b>", th_style),
        Paragraph("<b>Supporting Evidence &amp; Reason</b>", th_style),
        Paragraph("<b>Status</b>", th_style),
    ]]
    for idx, r in enumerate(recs, start=1):
        status_label = "Simulated Playbook" if "simulated" in str(r).lower() else "Recommended"
        status_color = "#0284C7" if "simulated" in str(r).lower() else "#B45309"
        target_ent = primary_alert.get("primary_user") if idx <= 2 else (primary_alert.get("primary_host") or "Network")
        recs_tbl_data.append([
            Paragraph(f"<b>P{idx}</b>", td_style),
            Paragraph(html.escape(str(r)), td_style),
            Paragraph(html.escape(str(target_ent or "Endpoint")), td_style),
            Paragraph(f"Events: {html.escape(all_ev_ref)}<br/><i>Triggered by {html.escape(safe_rule_id)}</i>", td_style),
            Paragraph(f"<font color='{status_color}'><b>{status_label}</b></font>", td_style),
        ])
    recs_table = Table(recs_tbl_data, colWidths=[32, 196, 80, 125, 78], repeatRows=1)
    recs_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F1F3F5')),
        ('BOX', (0, 0), (-1, -1), 0.6, colors.HexColor('#C7CDD3')),
        ('LINEBELOW', (0, 0), (-1, 0), 0.8, colors.HexColor('#475569')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#DDE2E7')),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8FAFC')]),
        ('PADDING', (0, 0), (-1, -1), 4.5),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
    ]))
    elements.append(recs_table)
    elements.append(Spacer(1, 6))

    caution_table = Table([[
        Paragraph(
            "<b>ANALYTICAL BOUNDARY:</b> Findings document telemetry correlation hypotheses, "
            "not definitive proof of compromise. Actions above are advisory only and are never executed automatically.",
            disclaimer_style,
        )
    ]], colWidths=[CONTENT_W])
    caution_table.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#FFFBEB')), ('BOX', (0, 0), (-1, -1), 0.6, colors.HexColor('#FDE68A')), ('PADDING', (0, 0), (-1, -1), 5)]))
    elements.append(caution_table)
    elements.append(Spacer(1, 8))

    # ── SECTION 9: REPORT METADATA & INTEGRITY VERIFICATION ───────────────────
    elements.append(Paragraph("<b>9. Report Metadata &amp; Integrity Verification</b>", h2_style))
    meta_integrity_tbl = Table([
        [Paragraph("<b>Report Version</b>", meta_label), Paragraph("2.5-ForAudit (A4)", td_style), Paragraph("<b>TraceX Version</b>", meta_label), Paragraph("TraceX Enterprise SOC v2.5.0", td_style)],
        [Paragraph("<b>Generated (UTC)</b>", meta_label), Paragraph(html.escape(now_str), td_style), Paragraph("<b>Incident Identifier</b>", meta_label), Paragraph(alert_id, td_style)],
        [Paragraph("<b>ATT&amp;CK Version</b>", meta_label), Paragraph(f"v{html.escape(m_ver['alert_version'])} (Active v{html.escape(m_ver['active_version'])})", td_style), Paragraph("<b>Export Scope</b>", meta_label), Paragraph(f"{len(chronological_events)} incident / {g_total:,} DB records", td_style)],
        [Paragraph("<b>Validated Context SHA-256</b>", meta_label), Paragraph(f"<font face='Courier' size='7.5'>{html.escape(ctx.get('context_sha256', ''))}</font>", td_style), Paragraph("<b>PDF Output Digest</b>", meta_label), Paragraph("Final PDF bytes SHA-256 returned in HTTP X-Report-SHA256 header (unsigned export).", td_style)],
    ], colWidths=[102, 154, 102, 153])
    meta_integrity_tbl.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F8FAFC')),
        ('BOX', (0, 0), (-1, -1), 0.6, colors.HexColor('#C7CDD3')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#DDE2E7')),
        ('PADDING', (0, 0), (-1, -1), 4.5),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
    ]))
    elements.append(meta_integrity_tbl)
    elements.append(Spacer(1, 5))

    cert_tbl = Table([[
        Paragraph(
            f"<i>{html.escape(ETHICAL_DISCLAIMER)}</i><br/>"
            "<b>AUDIT NOTICE:</b> Report generated from local SQLite telemetry records. "
            "Findings represent correlation hypotheses requiring human analyst corroboration. Authorized SOC evaluation use only.",
            disclaimer_style,
        )
    ]], colWidths=[CONTENT_W])
    cert_tbl.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F4F6F8')), ('BOX', (0, 0), (-1, -1), 0.6, colors.HexColor('#C7CDD3')), ('PADDING', (0, 0), (-1, -1), 5)]))
    elements.append(cert_tbl)

    doc.build(
        elements,
        canvasmaker=lambda *args, **kwargs: NumberedCanvas(*args, classification_label=classification_hdr, **kwargs),
    )
    buffer.seek(0)
    pdf_bytes = buffer.getvalue()

    if validate:
        validate_report_integrity(ctx, pdf_bytes=pdf_bytes, strict=True)

    return pdf_bytes


def generate_csv_export(events: List[Dict[str, Any]], date_format: str = "YYYY-MM-DD", time_format: str = "24h") -> str:
    """
    Generates a CSV export of event telemetry.

    Security: Every cell that could contain analyst or ingested text is sanitised to prevent
    spreadsheet formula-injection attacks.  Values whose first character is one of
    = + - @ TAB CR are prefixed with a single apostrophe so that Microsoft Excel,
    LibreOffice Calc, and Google Sheets do not interpret them as formula starters.
    The apostrophe is documented here as a sanitisation transformation; it is NOT
    part of the original evidence value.  The original value is preserved in the DB.
    """
    _FORMULA_TRIGGERS = ('=', '+', '-', '@', '\t', '\r')

    def _csv_safe(value) -> str:
        """Return a spreadsheet-safe string representation of a cell value."""
        if value is None:
            return ""
        s = str(value)
        if s and s[0] in _FORMULA_TRIGGERS:
            return "'" + s
        return s

    output = io.StringIO()
    fieldnames = [
        "id", "timestamp", "category", "event_type", "user", "source_ip",
        "dest_ip", "host", "dest_host", "port", "protocol", "bytes_out",
        "action", "severity_score", "status", "raw_log"
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames, quoting=csv.QUOTE_ALL)
    writer.writeheader()
    for ev in events:
        row = {}
        for k in fieldnames:
            val = ev.get(k)
            if k == "timestamp" and val:
                val = _format_timestamp_for_export(str(val), date_format, time_format)
            row[k] = _csv_safe(val)
        writer.writerow(row)
    return output.getvalue()
