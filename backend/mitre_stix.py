"""
Modern MITRE ATT&CK STIX 2.1 Engine for TraceX.

Supports:
- Authoritative versioned STIX 2.1 bundle ingestion & updates
- Detection Strategies (DET) -> Analytics (AN) -> Data Components (DC) chain
- Handling of revoked (via `revoked` + `revoked-by`), deprecated (`x_mitre_deprecated`),
  and updated objects
- Evidence-based technique mapping (Candidate vs Validated based on observed Data Components
  and supporting event thresholds — never keyword matching alone)
- Five explicit MITRE detection coverage states:
  1. Not assessed
  2. Telemetry unavailable
  3. Telemetry available, no detection implemented
  4. Detection implemented, not validated
  5. Detection validated
- MITRE ATT&CK Navigator v4.5 layer JSON export
"""

import hashlib
import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from database import get_db, get_alert_by_id, get_alert_mitre_assessments, save_alert_mitre_assessment
from mitre import ETHICAL_DISCLAIMER, get_mitre_context


LATEST_OFFICIAL_ATTACK_VERSION = "20.1"
LATEST_OFFICIAL_RELEASE_DATE = "2026-11-05"
LATEST_OFFICIAL_SOURCE = "MITRE ATT&CK STIX 2.1 Enterprise (mitre-attack/attack-stix-data v20.1)"
OFFICIAL_STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
OFFICIAL_MITRE_IDENTITY_ID = "identity--c78cb6e5-0c4b-4611-8297-d1b8b55e40b5"

# Reference counts from official mitre-attack/attack-stix-data enterprise-attack v20.1
OFFICIAL_ENTERPRISE_COUNTS_V20_1: Dict[str, int] = {
    "techniques": 867,
    "detection_strategies": 708,
    "analytics": 1773,
    "data_components": 109,
    "tactics": 15,
}

KNOWN_OFFICIAL_ATTACK_VERSIONS: Set[str] = {
    "13.1", "14.0", "14.1", "15.0", "15.1", "16.0", "16.1",
    "17.0", "17.1", "18.0", "18.1", "19.0", "20.0", "20.1",
}

OFFICIAL_STIX_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "datasets",
    "enterprise-attack-official.json",
)
DEFAULT_STIX_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "datasets",
    "mitre_attack_stix_v20_1.json",
)
LEGACY_V16_STIX_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "datasets",
    "mitre_attack_stix_v16_1.json",
)

_DEFAULT_BUNDLE_CACHE: Optional[Dict[str, Any]] = None
_MODEL_CACHE: Dict[Tuple[str, str, int], Dict[str, Any]] = {}
_SEMVER_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?$")


def _version_tuple(ver: Optional[str]) -> Tuple[int, ...]:
    if not ver:
        return (0,)
    parts: List[int] = []
    for tok in str(ver).strip().lstrip("vV").split("."):
        digits = "".join(ch for ch in tok if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts) if parts else (0,)


def _get_default_stix_bundle() -> Optional[Dict[str, Any]]:
    global _DEFAULT_BUNDLE_CACHE
    if _DEFAULT_BUNDLE_CACHE is None:
        for target in (OFFICIAL_STIX_PATH, DEFAULT_STIX_PATH, LEGACY_V16_STIX_PATH):
            if os.path.exists(target):
                with open(target, "r", encoding="utf-8") as f:
                    _DEFAULT_BUNDLE_CACHE = json.load(f)
                break
    return _DEFAULT_BUNDLE_CACHE


def _is_official_mitre_bundle(bundle: Dict[str, Any], source_name: str = "") -> bool:
    """Determines whether a STIX bundle originates from official MITRE ATT&CK vs a custom/curated subset."""
    objs = bundle.get("objects") or []
    has_mitre_identity = any(
        isinstance(o, dict) and o.get("id") == OFFICIAL_MITRE_IDENTITY_ID
        for o in objs[:50]
    ) or any(
        isinstance(o, dict) and o.get("id") == OFFICIAL_MITRE_IDENTITY_ID
        for o in objs
    )
    tech_count = sum(1 for o in objs if isinstance(o, dict) and o.get("type") == "attack-pattern")
    if has_mitre_identity and tech_count >= 500:
        return True
    if "enterprise-attack-official" in (source_name or "").lower() and tech_count >= 500:
        return True
    return False

COVERAGE_STATES = (
    "Not assessed",
    "Telemetry unavailable",
    "Telemetry available, no detection implemented",
    "Detection implemented, not validated",
    "Detection validated",
)

NAVIGATOR_COLORS = {
    "Not assessed": "#E2E8F0",
    "Telemetry unavailable": "#FEE2E2",
    "Telemetry available, no detection implemented": "#FEF3C7",
    "Detection implemented, not validated": "#DBEAFE",
    "Detection validated": "#BBF7D0",
}

NAVIGATOR_SCORES = {
    "Not assessed": 0,
    "Telemetry unavailable": 1,
    "Telemetry available, no detection implemented": 2,
    "Detection implemented, not validated": 3,
    "Detection validated": 4,
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_external_id(obj: Dict[str, Any]) -> Optional[str]:
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return str(ref["external_id"]).strip()
    return None


def _extract_tactics(obj: Dict[str, Any], tactic_map: Dict[str, Dict[str, Any]]) -> Tuple[str, str]:
    phases = obj.get("kill_chain_phases") or []
    tactic_names: List[str] = []
    tactic_ids: List[str] = []
    for p in phases:
        if isinstance(p, dict) and p.get("kill_chain_name") == "mitre-attack":
            short = str(p.get("phase_name") or "").strip()
            t_obj = tactic_map.get(short)
            if t_obj:
                tactic_names.append(t_obj["name"])
                if t_obj.get("external_id"):
                    tactic_ids.append(t_obj["external_id"])
            elif short:
                tactic_names.append(short.replace("-", " ").title())
    if not tactic_names:
        return "Investigation Needed", "TA0000"
    return ", ".join(tactic_names), (tactic_ids[0] if tactic_ids else "TA0000")


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone()
    return row is not None


def ensure_stix_initialized() -> Optional[str]:
    """
    Ensures the MITRE STIX SQLite tables are populated from the official Enterprise STIX 2.1
    dataset (v20.1) non-destructively. Upgrades partial subgraphs of v20.1 to the full official
    bundle when `enterprise-attack-official.json` is present, while preserving historical versions
    and never touching alerts, events, or cases.
    Returns active MITRE version label or None.
    """
    conn = get_db()
    active_ver: Optional[str] = None
    has_latest = False
    latest_is_full_official = False
    try:
        if not _table_exists(conn, "mitre_stix_versions"):
            return None
        rows = conn.execute(
            "SELECT version, is_active, object_count, source_namespace FROM mitre_stix_versions ORDER BY is_active DESC, imported_at DESC"
        ).fetchall()
        versions_map = {r["version"]: dict(r) for r in rows}
        has_latest = LATEST_OFFICIAL_ATTACK_VERSION in versions_map
        if has_latest:
            vinfo = versions_map[LATEST_OFFICIAL_ATTACK_VERSION]
            obj_rows_cnt = conn.execute(
                "SELECT COUNT(*) FROM mitre_stix_objects WHERE version = ?",
                (LATEST_OFFICIAL_ATTACK_VERSION,),
            ).fetchone()[0]
            latest_is_full_official = (
                int(vinfo.get("object_count") or 0) >= 1000
                and obj_rows_cnt >= 1000
                and (vinfo.get("source_namespace") or "mitre-official") == "mitre-official"
            )
        active_row = next((r for r in rows if r["is_active"]), None)
        active_ver = active_row["version"] if active_row else None
        if active_ver and has_latest and (latest_is_full_official or not os.path.exists(OFFICIAL_STIX_PATH)):
            return active_ver
    finally:
        conn.close()

    bundle = _get_default_stix_bundle()
    if bundle is not None and (not has_latest or (os.path.exists(OFFICIAL_STIX_PATH) and not latest_is_full_official)):
        should_activate = (active_ver is None) or (_version_tuple(active_ver) <= _version_tuple(LATEST_OFFICIAL_ATTACK_VERSION))
        is_official = _is_official_mitre_bundle(bundle, LATEST_OFFICIAL_SOURCE)
        res = import_stix_bundle(
            bundle,
            source_name=LATEST_OFFICIAL_SOURCE if is_official else "TraceX Bundled STIX Snapshot",
            source_url=OFFICIAL_STIX_URL if is_official else None,
            source_namespace="mitre-official" if is_official else "tracex-custom",
            activate=should_activate,
            replace_version_objects=bool(has_latest and not latest_is_full_official and is_official),
        )
        return res["version"] if should_activate else active_ver
    return active_ver


def is_valid_attack_version(version: Optional[str], registered_versions: Optional[Set[str]] = None) -> bool:
    """Validates that an ATT&CK version string is well-formed and backed by known/imported STIX releases."""
    if not version or not isinstance(version, str):
        return False
    clean = version.strip().lstrip("vV")
    if not _SEMVER_RE.match(clean):
        return False
    if registered_versions is None:
        conn = get_db()
        try:
            if _table_exists(conn, "mitre_stix_versions"):
                rows = conn.execute("SELECT version FROM mitre_stix_versions").fetchall()
                registered_versions = {r["version"] for r in rows}
            else:
                registered_versions = set()
        finally:
            conn.close()
    if clean in registered_versions or clean in KNOWN_OFFICIAL_ATTACK_VERSIONS:
        return True
    return False


def check_mitre_version_status(alert_version: Optional[str] = None) -> Dict[str, Any]:
    """
    Checks active STIX version and optional alert-pinned ATT&CK version against
    the latest official ATT&CK release (v20.1).
    """
    info = list_stix_versions()
    active_ver = info.get("active_version") or LATEST_OFFICIAL_ATTACK_VERSION
    registered = {v["version"] for v in info.get("versions", []) if v.get("version")}
    effective_alert_ver = (alert_version or active_ver).strip().lstrip("vV")

    valid_alert = is_valid_attack_version(effective_alert_ver, registered_versions=registered)
    valid_active = is_valid_attack_version(active_ver, registered_versions=registered)
    is_active_outdated = valid_active and (_version_tuple(active_ver) < _version_tuple(LATEST_OFFICIAL_ATTACK_VERSION))
    is_alert_outdated = valid_alert and (_version_tuple(effective_alert_ver) < _version_tuple(LATEST_OFFICIAL_ATTACK_VERSION))

    notices: List[str] = []
    if not valid_alert:
        notices.append(f"Invalid or unrecognized ATT&CK dataset version '{alert_version}'.")
    elif is_alert_outdated:
        notices.append(
            f"Historical investigation mapping uses ATT&CK v{effective_alert_ver}; "
            f"latest official release is v{LATEST_OFFICIAL_ATTACK_VERSION} (published {LATEST_OFFICIAL_RELEASE_DATE})."
        )
    if is_active_outdated:
        notices.append(
            f"Active local STIX bundle v{active_ver} is behind latest official release v{LATEST_OFFICIAL_ATTACK_VERSION}."
        )

    return {
        "alert_version": effective_alert_ver,
        "active_version": active_ver,
        "latest_official_version": LATEST_OFFICIAL_ATTACK_VERSION,
        "latest_official_release_date": LATEST_OFFICIAL_RELEASE_DATE,
        "latest_official_source": LATEST_OFFICIAL_SOURCE,
        "is_valid_version": valid_alert and valid_active,
        "is_alert_outdated": is_alert_outdated,
        "is_active_outdated": is_active_outdated,
        "notices": notices,
        "registered_versions": sorted(registered),
    }


def import_stix_bundle(
    bundle: Dict[str, Any],
    version_override: Optional[str] = None,
    source_name: str = "STIX 2.1 Bundle Import",
    activate: bool = True,
    source_url: Optional[str] = None,
    release_date: Optional[str] = None,
    domain: str = "enterprise-attack",
    source_namespace: Optional[str] = None,
    replace_version_objects: bool = False,
) -> Dict[str, Any]:
    """
    Imports or updates a versioned MITRE ATT&CK STIX 2.1 bundle into SQLite.
    Handles object additions, updates, revoked flags (`revoked-by`), and `x_mitre_deprecated`.
    Preserves original STIX identifiers, separates official MITRE objects (`mitre-official`)
    from custom/curated extensions (`tracex-custom`), and is idempotent & rollback-safe.
    Never deletes active telemetry, alerts, or cases.
    """
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise ValueError("Invalid STIX 2.1 payload: expected object with type='bundle' and 'objects' list.")

    objs = bundle["objects"]
    detected_version = version_override or str(bundle.get("x_mitre_version") or "").strip()
    detected_spec = str(bundle.get("x_mitre_attack_spec_version") or "").strip()
    detected_release_date = release_date

    for obj in objs:
        if isinstance(obj, dict) and obj.get("type") == "x-mitre-collection":
            if not detected_version and obj.get("x_mitre_version"):
                detected_version = str(obj["x_mitre_version"]).strip()
            if not detected_spec and obj.get("x_mitre_attack_spec_version"):
                detected_spec = str(obj["x_mitre_attack_spec_version"]).strip()
            if not detected_release_date and obj.get("modified"):
                detected_release_date = str(obj["modified"]).strip()
            break

    if not detected_version:
        detected_version = f"custom-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M')}"
    if not detected_spec:
        detected_spec = "3.3.0"

    effective_ns = source_namespace or ("mitre-official" if _is_official_mitre_bundle(bundle, source_name) else "tracex-custom")
    checksum = hashlib.sha256(
        json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    # Pre-compute counts and subtechnique parent mapping
    object_type_counts: Dict[str, int] = {}
    relationship_type_counts: Dict[str, int] = {}
    stix_to_ext: Dict[str, str] = {}
    subtech_parent_stix: Dict[str, str] = {}
    tactic_map: Dict[str, Dict[str, Any]] = {}

    for o in objs:
        if not isinstance(o, dict) or not o.get("type"):
            continue
        otype = o["type"]
        object_type_counts[otype] = object_type_counts.get(otype, 0) + 1
        sid = o.get("id")
        if otype == "relationship":
            rtype = str(o.get("relationship_type") or "")
            relationship_type_counts[rtype] = relationship_type_counts.get(rtype, 0) + 1
            if rtype == "subtechnique-of" and o.get("source_ref") and o.get("target_ref"):
                subtech_parent_stix[str(o["source_ref"])] = str(o["target_ref"])
        else:
            if sid:
                ext = _extract_external_id(o)
                if ext:
                    stix_to_ext[str(sid)] = ext
            if otype == "x-mitre-tactic" and o.get("x_mitre_shortname"):
                tactic_map[str(o["x_mitre_shortname"])] = {
                    "name": o.get("name") or o["x_mitre_shortname"],
                    "external_id": _extract_external_id(o) or "",
                }

    counts_summary = {
        "total_objects": len(objs),
        "object_types": object_type_counts,
        "relationship_types": relationship_type_counts,
    }

    now = _utc_now()
    conn = get_db()
    cursor = conn.cursor()

    added_count = 0
    updated_count = 0
    revoked_count = 0
    deprecated_count = 0
    rel_count = 0

    try:
        existing_ver = cursor.execute(
            "SELECT version, checksum, object_count FROM mitre_stix_versions WHERE version = ?",
            (detected_version,),
        ).fetchone()

        if (
            not replace_version_objects
            and existing_ver is not None
            and existing_ver["checksum"] == checksum
            and int(existing_ver["object_count"] or 0) == len(objs)
        ):
            if activate:
                cursor.execute("UPDATE mitre_stix_versions SET is_active = 0")
                cursor.execute("UPDATE mitre_stix_versions SET is_active = 1 WHERE version = ?", (detected_version,))
                conn.commit()
            _MODEL_CACHE.clear()
            return {
                "version": detected_version,
                "activated": activate,
                "total_objects": len(objs),
                "added_objects": 0,
                "updated_objects": 0,
                "relationships": relationship_type_counts and sum(relationship_type_counts.values()) or 0,
                "revoked_objects": sum(1 for o in objs if isinstance(o, dict) and o.get("revoked") is True),
                "deprecated_objects": sum(1 for o in objs if isinstance(o, dict) and o.get("x_mitre_deprecated") is True),
                "checksum": checksum,
                "source_namespace": effective_ns,
                "idempotent_skip": True,
                "imported_at": now,
            }

        if replace_version_objects:
            cursor.execute("DELETE FROM mitre_stix_objects WHERE version = ?", (detected_version,))
            cursor.execute("DELETE FROM mitre_stix_relationships WHERE version = ?", (detected_version,))
            existing_map = {}
        else:
            existing_rows = cursor.execute(
                "SELECT stix_id, modified, raw_json FROM mitre_stix_objects WHERE version = ?",
                (detected_version,),
            ).fetchall()
            existing_map = {r["stix_id"]: r for r in existing_rows}

        if activate:
            cursor.execute("UPDATE mitre_stix_versions SET is_active = 0")

        cursor.execute(
            """
            INSERT INTO mitre_stix_versions (
                version, spec_version, source_name, object_count, imported_at, is_active,
                domain, source_url, release_date, checksum, import_status, counts_json, source_namespace
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(version) DO UPDATE SET
                spec_version = excluded.spec_version,
                source_name = excluded.source_name,
                object_count = excluded.object_count,
                imported_at = excluded.imported_at,
                is_active = CASE WHEN excluded.is_active = 1 THEN 1 ELSE mitre_stix_versions.is_active END,
                domain = excluded.domain,
                source_url = COALESCE(excluded.source_url, mitre_stix_versions.source_url),
                release_date = COALESCE(excluded.release_date, mitre_stix_versions.release_date),
                checksum = excluded.checksum,
                import_status = excluded.import_status,
                counts_json = excluded.counts_json,
                source_namespace = excluded.source_namespace
            """,
            (
                detected_version,
                detected_spec,
                source_name,
                len(objs),
                now,
                1 if activate else 0,
                domain,
                source_url,
                detected_release_date,
                checksum,
                "completed",
                json.dumps(counts_summary),
                effective_ns,
            ),
        )

        rel_batch: List[Tuple[Any, ...]] = []
        obj_batch: List[Tuple[Any, ...]] = []

        for o in objs:
            if not isinstance(o, dict) or not o.get("id") or not o.get("type"):
                continue
            otype = o["type"]
            stix_id = str(o["id"])
            obj_ns = "tracex-custom" if o.get("x_tracex_custom") else effective_ns
            raw_str = json.dumps(o)

            if otype == "relationship":
                rel_batch.append((
                    detected_version,
                    stix_id,
                    str(o.get("relationship_type") or ""),
                    str(o.get("source_ref") or ""),
                    str(o.get("target_ref") or ""),
                    raw_str,
                    obj_ns,
                ))
                rel_count += 1
                continue

            ext_id = _extract_external_id(o) or stix_id
            revoked = 1 if o.get("revoked") is True else 0
            deprecated = 1 if o.get("x_mitre_deprecated") is True else 0
            if revoked:
                revoked_count += 1
            if deprecated:
                deprecated_count += 1

            tactic_name, tactic_id = _extract_tactics(o, tactic_map) if otype == "attack-pattern" else ("", "")
            modified = str(o.get("modified") or now)
            platforms = o.get("x_mitre_platforms")
            platforms_json = json.dumps(platforms) if isinstance(platforms, list) else None
            is_subtech = 1 if o.get("x_mitre_is_subtechnique") is True else 0
            parent_tid = None
            if is_subtech:
                parent_sid = subtech_parent_stix.get(stix_id)
                if parent_sid and parent_sid in stix_to_ext:
                    parent_tid = stix_to_ext[parent_sid]
                elif "." in ext_id:
                    parent_tid = ext_id.split(".", 1)[0]
            obj_spec = str(o.get("x_mitre_attack_spec_version") or detected_spec)

            if stix_id not in existing_map:
                added_count += 1
            elif existing_map[stix_id]["raw_json"] != raw_str:
                updated_count += 1

            obj_batch.append((
                detected_version,
                stix_id,
                otype,
                ext_id,
                str(o.get("name") or ext_id),
                str(o.get("description") or ""),
                tactic_name,
                tactic_id,
                revoked,
                deprecated,
                modified,
                raw_str,
                platforms_json,
                is_subtech,
                parent_tid,
                obj_ns,
                obj_spec,
            ))

        if rel_batch:
            cursor.executemany(
                """
                INSERT INTO mitre_stix_relationships (
                    version, stix_id, relationship_type, source_ref, target_ref, raw_json, source_namespace
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(version, stix_id) DO UPDATE SET
                    relationship_type = excluded.relationship_type,
                    source_ref = excluded.source_ref,
                    target_ref = excluded.target_ref,
                    raw_json = excluded.raw_json,
                    source_namespace = excluded.source_namespace
                """,
                rel_batch,
            )

        if obj_batch:
            cursor.executemany(
                """
                INSERT INTO mitre_stix_objects (
                    version, stix_id, object_type, external_id, name, description,
                    tactic, tactic_id, revoked, deprecated, modified, raw_json,
                    platforms_json, is_subtechnique, parent_technique_id, source_namespace, attack_spec_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(version, stix_id) DO UPDATE SET
                    object_type = excluded.object_type,
                    external_id = excluded.external_id,
                    name = excluded.name,
                    description = excluded.description,
                    tactic = excluded.tactic,
                    tactic_id = excluded.tactic_id,
                    revoked = excluded.revoked,
                    deprecated = excluded.deprecated,
                    modified = excluded.modified,
                    raw_json = excluded.raw_json,
                    platforms_json = excluded.platforms_json,
                    is_subtechnique = excluded.is_subtechnique,
                    parent_technique_id = excluded.parent_technique_id,
                    source_namespace = excluded.source_namespace,
                    attack_spec_version = excluded.attack_spec_version
                """,
                obj_batch,
            )

        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    _MODEL_CACHE.clear()
    return {
        "version": detected_version,
        "activated": activate,
        "total_objects": len(objs),
        "added_objects": added_count,
        "updated_objects": updated_count,
        "relationships": rel_count,
        "revoked_objects": revoked_count,
        "deprecated_objects": deprecated_count,
        "checksum": checksum,
        "source_namespace": effective_ns,
        "counts": counts_summary,
        "imported_at": now,
    }


def list_stix_versions() -> Dict[str, Any]:
    ensure_stix_initialized()
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT * FROM mitre_stix_versions ORDER BY is_active DESC, imported_at DESC"
        ).fetchall()
        versions = []
        for r in rows:
            d = dict(r)
            if d.get("counts_json"):
                try:
                    d["counts"] = json.loads(d["counts_json"])
                except Exception:
                    d["counts"] = {}
            versions.append(d)
        active = next(
            (v["version"] for v in versions if v.get("is_active")),
            versions[0]["version"] if versions else LATEST_OFFICIAL_ATTACK_VERSION,
        )
        return {
            "active_version": active,
            "latest_official_version": LATEST_OFFICIAL_ATTACK_VERSION,
            "latest_official_release_date": LATEST_OFFICIAL_RELEASE_DATE,
            "is_outdated": _version_tuple(active) < _version_tuple(LATEST_OFFICIAL_ATTACK_VERSION),
            "versions": versions,
        }
    finally:
        conn.close()


def activate_stix_version(version: str) -> bool:
    conn = get_db()
    try:
        row = conn.execute("SELECT 1 FROM mitre_stix_versions WHERE version = ?", (version,)).fetchone()
        if not row:
            return False
        conn.execute("UPDATE mitre_stix_versions SET is_active = 0")
        conn.execute("UPDATE mitre_stix_versions SET is_active = 1 WHERE version = ?", (version,))
        conn.commit()
        _MODEL_CACHE.clear()
        return True
    finally:
        conn.close()


def compare_stix_versions(version_a: str, version_b: str) -> Dict[str, Any]:
    """Compares two imported STIX versions (added, removed, modified, revoked, deprecated)."""
    conn = get_db()
    try:
        rows_a = conn.execute(
            "SELECT stix_id, object_type, external_id, name, revoked, deprecated, modified FROM mitre_stix_objects WHERE version = ?",
            (version_a,),
        ).fetchall()
        rows_b = conn.execute(
            "SELECT stix_id, object_type, external_id, name, revoked, deprecated, modified FROM mitre_stix_objects WHERE version = ?",
            (version_b,),
        ).fetchall()
    finally:
        conn.close()

    if not rows_a:
        raise ValueError(f"STIX version '{version_a}' not found or empty")
    if not rows_b:
        raise ValueError(f"STIX version '{version_b}' not found or empty")

    map_a = {r["stix_id"]: dict(r) for r in rows_a}
    map_b = {r["stix_id"]: dict(r) for r in rows_b}

    added = [map_b[sid] for sid in (set(map_b) - set(map_a))]
    removed = [map_a[sid] for sid in (set(map_a) - set(map_b))]
    modified = []
    newly_revoked = []
    newly_deprecated = []
    for sid in (set(map_a) & set(map_b)):
        a, b = map_a[sid], map_b[sid]
        if a["modified"] != b["modified"] or a["name"] != b["name"]:
            modified.append({"stix_id": sid, "external_id": b["external_id"], "object_type": b["object_type"], "name": b["name"]})
        if not a["revoked"] and b["revoked"]:
            newly_revoked.append({"stix_id": sid, "external_id": b["external_id"], "object_type": b["object_type"], "name": b["name"]})
        if not a["deprecated"] and b["deprecated"]:
            newly_deprecated.append({"stix_id": sid, "external_id": b["external_id"], "object_type": b["object_type"], "name": b["name"]})

    return {
        "version_a": version_a,
        "version_b": version_b,
        "counts": {
            "version_a_objects": len(map_a),
            "version_b_objects": len(map_b),
            "added": len(added),
            "removed": len(removed),
            "modified": len(modified),
            "newly_revoked": len(newly_revoked),
            "newly_deprecated": len(newly_deprecated),
        },
        "added_sample": [{"external_id": x["external_id"], "object_type": x["object_type"], "name": x["name"]} for x in added[:25]],
        "removed_sample": [{"external_id": x["external_id"], "object_type": x["object_type"], "name": x["name"]} for x in removed[:25]],
        "modified_sample": modified[:25],
        "newly_revoked_sample": newly_revoked[:25],
        "newly_deprecated_sample": newly_deprecated[:25],
    }


def load_stix_model(version: Optional[str] = None) -> Dict[str, Any]:
    """
    Loads Technique -> DET -> AN -> DC graph (plus legacy Data Source / direct DC compatibility)
    for the active or specified STIX version.
    """
    ensure_stix_initialized()
    conn = get_db()
    try:
        if not version:
            vrow = conn.execute(
                "SELECT version, checksum, object_count, source_namespace, imported_at, release_date, source_name, counts_json FROM mitre_stix_versions WHERE is_active = 1 ORDER BY imported_at DESC LIMIT 1"
            ).fetchone()
        else:
            vrow = conn.execute(
                "SELECT version, checksum, object_count, source_namespace, imported_at, release_date, source_name, counts_json FROM mitre_stix_versions WHERE version = ? LIMIT 1",
                (version,),
            ).fetchone()

        if vrow:
            version = vrow["version"]
            cache_key = (version, str(vrow["checksum"] or vrow["imported_at"] or ""), int(vrow["object_count"] or 0))
            if cache_key in _MODEL_CACHE:
                return _MODEL_CACHE[cache_key]
            version_meta = dict(vrow)
        else:
            version = version or "16.1"
            cache_key = None
            version_meta = {}

        obj_rows = conn.execute(
            """
            SELECT * FROM mitre_stix_objects
            WHERE version = ?
              AND object_type IN (
                'x-mitre-tactic', 'x-mitre-data-component', 'x-mitre-data-source',
                'x-mitre-analytic', 'x-mitre-detection-strategy', 'attack-pattern'
              )
            """,
            (version,),
        ).fetchall()
        rel_rows = conn.execute(
            """
            SELECT * FROM mitre_stix_relationships
            WHERE version = ?
              AND relationship_type IN ('revoked-by', 'subtechnique-of', 'detects')
            """,
            (version,),
        ).fetchall()
    finally:
        conn.close()

    by_stix: Dict[str, Dict[str, Any]] = {}
    by_ext: Dict[str, Dict[str, Any]] = {}
    tactics: List[Dict[str, Any]] = []
    data_sources: Dict[str, Dict[str, Any]] = {}
    data_components: Dict[str, Dict[str, Any]] = {}
    analytics: Dict[str, Dict[str, Any]] = {}
    det_strategies: Dict[str, Dict[str, Any]] = {}
    techniques: Dict[str, Dict[str, Any]] = {}

    for r in obj_rows:
        d = dict(r)
        d["raw"] = json.loads(d.pop("raw_json") or "{}")
        d["revoked"] = bool(d.get("revoked"))
        d["deprecated"] = bool(d.get("deprecated"))
        d["is_subtechnique"] = bool(d.get("is_subtechnique")) or bool(d["raw"].get("x_mitre_is_subtechnique"))
        d["platforms"] = d["raw"].get("x_mitre_platforms") or []
        d["source_namespace"] = d.get("source_namespace") or "mitre-official"
        by_stix[d["stix_id"]] = d
        if d.get("external_id"):
            by_ext[d["external_id"]] = d
        otype = d["object_type"]
        if otype == "x-mitre-tactic":
            tactics.append(d)
        elif otype == "x-mitre-data-source":
            data_sources[d["stix_id"]] = d
        elif otype == "x-mitre-data-component":
            data_components[d["stix_id"]] = d
        elif otype == "x-mitre-analytic":
            analytics[d["stix_id"]] = d
        elif otype == "x-mitre-detection-strategy":
            det_strategies[d["stix_id"]] = d
        elif otype == "attack-pattern":
            techniques[d["external_id"]] = d

    revoked_by_map: Dict[str, str] = {}
    subtechnique_of: Dict[str, str] = {}
    det_for_tech_stix: Dict[str, List[str]] = {}
    direct_dc_for_tech_stix: Dict[str, List[str]] = {}

    for rel in rel_rows:
        rtype = rel["relationship_type"]
        src = rel["source_ref"]
        tgt = rel["target_ref"]
        if rtype == "revoked-by" and src in by_stix and tgt in by_stix:
            revoked_by_map[src] = by_stix[tgt]["external_id"]
        elif rtype == "subtechnique-of" and src in by_stix and tgt in by_stix:
            subtechnique_of[by_stix[src]["external_id"]] = by_stix[tgt]["external_id"]
        elif rtype == "detects":
            if src in det_strategies:
                det_for_tech_stix.setdefault(tgt, []).append(src)
            elif src in data_components:
                direct_dc_for_tech_stix.setdefault(tgt, []).append(src)

    # Resolve logical chain per technique:
    # 1. Current: Technique <-(detects)- DET -> AN -> DC
    # 2. Legacy (without fabricating DET/AN): Technique <-(detects)- DC (-> DS)
    tech_chains: Dict[str, Dict[str, Any]] = {}
    for tid, tech in techniques.items():
        stix_id = tech["stix_id"]
        det_ids = det_for_tech_stix.get(stix_id, [])
        dets_out: List[Dict[str, Any]] = []
        ans_out: List[Dict[str, Any]] = []
        dcs_out: Dict[str, Dict[str, Any]] = {}
        legacy_ds_out: Dict[str, Dict[str, Any]] = {}

        for det_sid in det_ids:
            det_obj = det_strategies.get(det_sid)
            if not det_obj:
                continue
            an_refs = det_obj["raw"].get("x_mitre_analytic_refs") or []
            det_an_ext: List[str] = []
            for an_sid in an_refs:
                an_obj = analytics.get(an_sid)
                if not an_obj:
                    continue
                det_an_ext.append(an_obj["external_id"])
                dc_refs = list(an_obj["raw"].get("x_mitre_data_component_refs") or [])
                for ls_ref in (an_obj["raw"].get("x_mitre_log_source_references") or []):
                    if isinstance(ls_ref, dict) and ls_ref.get("x_mitre_data_component_ref"):
                        d_sid = ls_ref["x_mitre_data_component_ref"]
                        if d_sid not in dc_refs:
                            dc_refs.append(d_sid)
                an_dc_ext: List[str] = []
                for dc_sid in dc_refs:
                    dc_obj = data_components.get(dc_sid)
                    if dc_obj:
                        an_dc_ext.append(dc_obj["external_id"])
                        dcs_out[dc_obj["external_id"]] = {
                            "id": dc_obj["external_id"],
                            "stix_id": dc_obj["stix_id"],
                            "name": dc_obj["name"],
                            "description": dc_obj["description"],
                        }
                ans_out.append({
                    "id": an_obj["external_id"],
                    "stix_id": an_obj["stix_id"],
                    "name": an_obj["name"],
                    "description": an_obj["description"],
                    "platforms": an_obj["raw"].get("x_mitre_platforms") or [],
                    "required_data_components": an_dc_ext,
                })
            dets_out.append({
                "id": det_obj["external_id"],
                "stix_id": det_obj["stix_id"],
                "name": det_obj["name"],
                "description": det_obj["description"],
                "analytic_ids": det_an_ext,
            })

        for dc_sid in direct_dc_for_tech_stix.get(stix_id, []):
            dc_obj = data_components.get(dc_sid)
            if dc_obj:
                dcs_out[dc_obj["external_id"]] = {
                    "id": dc_obj["external_id"],
                    "stix_id": dc_obj["stix_id"],
                    "name": dc_obj["name"],
                    "description": dc_obj["description"],
                    "legacy_direct_detects": True,
                }
                ds_sid = dc_obj["raw"].get("x_mitre_data_source_ref")
                if ds_sid and ds_sid in data_sources:
                    ds_obj = data_sources[ds_sid]
                    legacy_ds_out[ds_obj["external_id"]] = {
                        "id": ds_obj["external_id"],
                        "stix_id": ds_obj["stix_id"],
                        "name": ds_obj["name"],
                        "deprecated": ds_obj["deprecated"],
                    }

        # Fallback: subtechniques inherit parent DET reference only if bundle has no direct DET rel
        if not dets_out and not direct_dc_for_tech_stix.get(stix_id) and tid in subtechnique_of:
            parent_tid = subtechnique_of[tid]
            parent_tech = techniques.get(parent_tid)
            if parent_tech:
                for det_sid in det_for_tech_stix.get(parent_tech["stix_id"], []):
                    det_obj = det_strategies.get(det_sid)
                    if det_obj:
                        dets_out.append({
                            "id": det_obj["external_id"],
                            "stix_id": det_obj["stix_id"],
                            "name": det_obj["name"],
                            "description": det_obj["description"],
                            "inherited_from": parent_tid,
                        })

        tech_chains[tid] = {
            **tech,
            "revoked_by": revoked_by_map.get(stix_id),
            "parent_technique": subtechnique_of.get(tid),
            "detection_strategies": dets_out,
            "analytics": ans_out,
            "required_data_components": list(dcs_out.values()),
            "legacy_data_sources": list(legacy_ds_out.values()),
        }

    counts_meta = {}
    if version_meta.get("counts_json"):
        try:
            counts_meta = json.loads(version_meta["counts_json"])
        except Exception:
            counts_meta = {}

    model = {
        "version": version,
        "version_meta": version_meta,
        "counts_meta": counts_meta,
        "tactics": tactics,
        "techniques": tech_chains,
        "detection_strategies": list(det_strategies.values()),
        "analytics": list(analytics.values()),
        "data_components": list(data_components.values()),
        "data_sources": list(data_sources.values()),
        "dc_by_ext": {d.get("external_id"): d for d in data_components.values()},
    }
    if cache_key is not None:
        if len(_MODEL_CACHE) >= 8:
            _MODEL_CACHE.clear()
        _MODEL_CACHE[cache_key] = model
    return model


# ─── Telemetry-to-Data-Component Classification ───────────────────────────────

_DC_ROLE_MAP_CACHE: Dict[int, Dict[str, str]] = {}


def _dc_name_to_id_map(dc_by_ext: Optional[Dict[str, Dict[str, Any]]]) -> Dict[str, str]:
    """
    Resolves semantic telemetry role names to exact Data Component IDs in the active STIX version
    (handles differences between ATT&CK v20.1 IDs and v16.1/custom STIX IDs automatically).
    """
    defaults = {
        "user account authentication": "DC0002",
        "logon session creation": "DC0067",
        "scheduled job creation": "DC0001",
        "os api execution": "DC0021",
        "process creation": "DC0032",
        "command execution": "DC0064",
        "process metadata": "DC0034",
        "network traffic flow": "DC0078",
        "network connection creation": "DC0082",
        "file access": "DC0055",
    }
    if not dc_by_ext:
        return defaults
    cache_key = id(dc_by_ext)
    cached = _DC_ROLE_MAP_CACHE.get(cache_key)
    if cached is not None and len(_DC_ROLE_MAP_CACHE) < 32:
        return cached
    out = dict(defaults)
    for ext_id, dc_obj in dc_by_ext.items():
        if not ext_id or not isinstance(dc_obj, dict):
            continue
        nm = str(dc_obj.get("name") or "").strip().lower()
        if nm:
            out[nm] = ext_id
            if "privilege execution" in nm or "os api" in nm:
                out["os api execution"] = ext_id
            if "share access" in nm or nm == "file access":
                out["file access"] = ext_id
    if len(_DC_ROLE_MAP_CACHE) >= 32:
        _DC_ROLE_MAP_CACHE.clear()
    _DC_ROLE_MAP_CACHE[cache_key] = out
    return out


def classify_event_data_components(
    event: Dict[str, Any],
    dc_by_ext: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Set[str]:
    """
    Maps an observed normalized telemetry record to MITRE ATT&CK Data Component IDs (DC*)
    for the active STIX dataset version.
    Grounded purely in observed category, event_type, fields, and structured metadata.
    """
    dcs: Set[str] = set()
    role_map = _dc_name_to_id_map(dc_by_ext)
    cat = (event.get("category") or "").upper()
    etype = (event.get("event_type") or "").lower()
    action = (event.get("action") or "").lower()
    status = (event.get("status") or "").lower()
    raw = (event.get("raw_log") or "").lower()
    meta = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}
    port = event.get("port")
    proto = (event.get("protocol") or "").upper()
    proc_meta = str(meta.get("process_name") or meta.get("process") or "").lower()

    if cat == "AUTHENTICATION" or "login" in etype or "logon" in etype or "auth" in etype:
        dcs.add(role_map["user account authentication"])
        if status == "success" or "succ" in action or "accept" in raw or meta.get("session_id"):
            dcs.add(role_map["logon session creation"])

    if cat in ("SYSTEM", "PROCESS") or "process" in etype or "exec" in etype or proc_meta:
        if "cron" in etype or "cron" in raw or "scheduled" in etype:
            dcs.add(role_map["scheduled job creation"])
        if (
            "sudo" in etype
            or "privilege" in etype
            or "sudo" in action
            or "elevated" in action
            or "sudo" in raw
            or meta.get("elevation_type")
        ):
            dcs.add(role_map["os api execution"])
            dcs.add(role_map["command execution"])
            if proc_meta or "sudo" in raw:
                dcs.add(role_map["process metadata"])
        if proc_meta or "process" in etype or "commandline=" in raw or "powershell" in raw:
            dcs.add(role_map["process creation"])
            if "commandline=" in raw or "powershell" in raw or "cmd" in proc_meta:
                dcs.add(role_map["command execution"])

    if cat == "NETWORK" or "network" in etype or event.get("dest_ip") or event.get("dest_host"):
        # Only emit network traffic/connection DCs when actual network flow/port/remote connection fields exist
        # (Wait: auth failures on synthetic-endpoint carry dest_ip/port metadata on AUTHENTICATION category rows;
        # do NOT count AUTHENTICATION-only rows as lateral Network Connection Creation!)
        is_net_row = (cat == "NETWORK") or ("network" in etype) or ("lateral" in etype) or ("data_transfer" in action) or ("exfil" in etype)
        if is_net_row:
            dcs.add(role_map["network traffic flow"])
            if (
                "lateral" in etype
                or "scan" in etype
                or "port" in etype
                or port in (22, 445, 3389, 5985, 5986, 135, 139, 21)
                or proto in ("SSH", "SMB", "RDP", "WINRM")
            ):
                dcs.add(role_map["network connection creation"])
            if meta.get("share_accessed") or "smb" in proto or port == 445:
                dcs.add(role_map["file access"])

    return dcs


def collect_available_data_components(
    events: List[Dict[str, Any]],
    dc_by_ext: Optional[Dict[str, Dict[str, Any]]] = None,
    sig_cache: Optional[Dict[Tuple[Any, ...], Set[str]]] = None,
) -> Dict[str, Dict[str, Any]]:
    """Aggregates Data Components actually present across a telemetry event collection using O(U) signature memoization."""
    dc_index: Dict[str, Dict[str, Any]] = {}
    if sig_cache is None:
        sig_cache = {}
    for e in events:
        meta = e.get("metadata")
        meta_is_dict = isinstance(meta, dict)
        has_proc = meta_is_dict and bool(meta.get("process_name") or meta.get("process"))
        has_sess = meta_is_dict and bool(meta.get("session_id"))
        has_elev = meta_is_dict and bool(meta.get("elevation_type"))
        has_share = meta_is_dict and bool(meta.get("share_accessed"))
        raw_val = e.get("raw_log")
        if raw_val:
            raw_low = raw_val.lower() if isinstance(raw_val, str) else str(raw_val).lower()
            raw_kw = (
                ("powershell" in raw_low)
                or ("sudo" in raw_low)
                or ("cron" in raw_low)
                or ("accept" in raw_low)
            )
        else:
            raw_kw = False
        sig = (
            e.get("category"),
            e.get("event_type"),
            e.get("action"),
            e.get("status"),
            e.get("port"),
            e.get("protocol"),
            bool(e.get("dest_ip") or e.get("dest_host")),
            has_proc,
            has_sess,
            has_elev,
            has_share,
            raw_kw,
        )
        dcs = sig_cache.get(sig)
        if dcs is None:
            dcs = classify_event_data_components(e, dc_by_ext=dc_by_ext)
            sig_cache[sig] = dcs
        eid = e.get("id")
        for dc in dcs:
            entry = dc_index.get(dc)
            if entry is None:
                dc_info = (dc_by_ext or {}).get(dc, {})
                entry = {
                    "id": dc,
                    "name": dc_info.get("name", dc),
                    "event_count": 0,
                    "sample_event_ids": [],
                }
                dc_index[dc] = entry
            entry["event_count"] += 1
            if eid and len(entry["sample_event_ids"]) < 25:
                entry["sample_event_ids"].append(eid)
    return dc_index


def _infer_telemetry_platforms(events: List[Dict[str, Any]]) -> Tuple[Set[str], bool, bool]:
    """
    Inspects supporting telemetry to determine observed OS/platform coverage and whether
    source telemetry comes from generic/synthetic endpoints lacking OS-specific provenance.
    Returns (inferred_platforms, platform_confirmed, is_synthetic_source).
    """
    platforms: Set[str] = set()
    is_synthetic_source = False
    for e in events:
        meta = e.get("metadata") if isinstance(e.get("metadata"), dict) else {}
        src_sys = str(meta.get("source_system") or "").lower()
        raw_l = str(e.get("raw_log") or "").lower()
        host_l = str(e.get("host") or "").lower()
        proto_l = str(e.get("protocol") or "").lower()
        proc_l = str(meta.get("process_name") or meta.get("process") or "").lower()

        if "synthetic" in src_sys or "synthetic" in raw_l:
            is_synthetic_source = True
        if any(tok in raw_l or tok in src_sys or tok in proc_l for tok in ("sysmon", "eventcode=46", "powershell", ".exe", "microsoft-ds")):
            platforms.add("windows")
        if any(tok in raw_l or tok in src_sys or tok in proc_l for tok in ("linux-auth", "sshd", "pam_unix", "sudo[", "sudo:", "auditd", "/usr/bin/", "cron")):
            platforms.add("linux")
        if any(tok in src_sys or tok in raw_l for tok in ("zeek", "firewall", "edge-fw", "netflow")):
            platforms.add("network")
        if e.get("category") == "NETWORK" or proto_l in ("ssh", "smb", "rdp", "tcp", "udp", "tls", "https"):
            if "synthetic-endpoint" not in src_sys:
                platforms.add("network")
        if any(tok in src_sys for tok in ("okta", "entra", "idp", "azuread")):
            platforms.add("identity provider")
        if "workstation" in host_l and not is_synthetic_source:
            platforms.add("windows")

    platform_confirmed = len(platforms) > 0
    return platforms, platform_confirmed, is_synthetic_source


def resolve_technique_id(technique_id: str, stix_model: Optional[Dict[str, Any]] = None) -> str:
    """Resolves revoked technique IDs cleanly to their replacement `revoked_by` ID when present."""
    model = stix_model or load_stix_model()
    tech = model["techniques"].get(technique_id)
    if tech and tech.get("revoked") and tech.get("revoked_by"):
        return tech["revoked_by"]
    return technique_id


def map_detection_to_mitre(
    technique_candidates: List[str],
    supporting_events: List[Dict[str, Any]],
    rule_id: str,
    min_events_for_validation: int = 1,
    stix_model: Optional[Dict[str, Any]] = None,
    rule_triggered: bool = True,
) -> List[Dict[str, Any]]:
    """
    Performs evidence-based MITRE ATT&CK mapping with separated validation dimensions:
      1. Detection rule validation status (`rule_validation_status`)
      2. MITRE analytic validation status (`analytic_validation_status` + per-AN breakdown)
      3. Incident-specific technique mapping status (`mapping_status` / `validation_status`)
      4. Evidence sufficiency (`evidence_sufficiency` + `evidence_sufficiency_detail`)

    Never labels an incident technique mapping as 'Validated' merely because a detection rule
    references that technique ID.
    """
    model = stix_model or load_stix_model()
    all_dc_by_ext = model.get("dc_by_ext") or {d.get("external_id"): d for d in model.get("data_components", [])}
    observed_dcs = collect_available_data_components(supporting_events, dc_by_ext=all_dc_by_ext)
    observed_dc_ids = set(observed_dcs.keys())
    inferred_platforms, platform_confirmed, is_synthetic_source = _infer_telemetry_platforms(supporting_events)
    distinct_users = {str(e.get("user")) for e in supporting_events if e.get("user")}

    rule_status = (
        f"Rule Triggered ({rule_id})"
        if rule_triggered and rule_id and not str(rule_id).startswith("UNVERIFIED")
        else "Rule Reference Only (Unverified Trigger)"
    )

    mappings: List[Dict[str, Any]] = []
    seen: Set[str] = set()

    for raw_tid in technique_candidates:
        tid = resolve_technique_id(raw_tid, model)
        resolved_from = raw_tid if tid != raw_tid else None
        if tid in seen:
            continue
        seen.add(tid)

        legacy = get_mitre_context(tid)
        stix_tech = model["techniques"].get(tid)

        if not stix_tech:
            mappings.append({
                "id": tid,
                "name": legacy.get("name", f"Technique {tid}"),
                "tactic": legacy.get("tactic", "Investigation Needed"),
                "tactic_id": legacy.get("tactic_id", "TA0000"),
                "description": legacy.get("description", ""),
                "benign_explanations": legacy.get("benign_explanations", []),
                "investigation_checklist": legacy.get("investigation_checklist", []),
                "mitre_version": model["version"],
                "stix_id": None,
                "revoked": False,
                "resolved_from": resolved_from,
                "deprecated": False,
                "detection_strategies": [],
                "analytics": [],
                "required_data_components": [],
                "available_telemetry": sorted(list(observed_dc_ids)),
                "missing_telemetry": [f"Technique {tid} not present in active STIX v{model['version']} bundle"],
                "supporting_event_ids": [],
                "mapping_confidence": 20,
                "rule_validation_status": rule_status,
                "analytic_validation_status": "Not Assessed (Absent in STIX Bundle)",
                "validation_status": "Insufficient Evidence",
                "mapping_status": "Insufficient Evidence",
                "evidence_sufficiency": "Insufficient",
                "evidence_sufficiency_detail": f"Technique {tid} does not exist in STIX v{model['version']}.",
                "validation_evidence": f"No STIX DET/AN/DC definition found for {tid} in v{model['version']}.",
                "reasoning": f"Rule {rule_id} referenced {tid}, which is absent from active STIX version {model['version']}.",
            })
            continue

        req_dcs = stix_tech.get("required_data_components", [])
        req_dc_ids = [d["id"] for d in req_dcs]
        avail_names = [
            f"{dc_id} ({all_dc_by_ext.get(dc_id, {}).get('name', dc_id)})"
            for dc_id in req_dc_ids
            if dc_id in observed_dc_ids
        ]
        missing_names = [
            f"{d['id']} ({d['name']})"
            for d in req_dcs
            if d["id"] not in observed_dc_ids
        ]

        # Collect matching event IDs contributing to required DCs
        dc_supporting_ids: List[str] = []
        for e in supporting_events:
            e_dcs = classify_event_data_components(e, dc_by_ext=all_dc_by_ext)
            if (req_dc_ids and (e_dcs & set(req_dc_ids))) or (not req_dc_ids and e.get("id")):
                if e.get("id"):
                    dc_supporting_ids.append(e["id"])

        req_count = len(req_dc_ids)
        avail_count = len(avail_names)
        ev_cnt = len(dc_supporting_ids)

        # Evaluate EVERY analytic in STIX DET -> AN -> DC chain individually
        an_summary: List[Dict[str, Any]] = []
        validated_ans: List[str] = []
        partial_ans: List[str] = []
        not_met_ans: List[str] = []
        multi_user_required = (tid == "T1110.003")

        for a in stix_tech.get("analytics", []):
            an_id = a["id"]
            an_req_ids = a.get("required_data_components", [])
            an_obs = [dc for dc in an_req_ids if dc in observed_dc_ids]
            an_miss = [dc for dc in an_req_ids if dc not in observed_dc_ids]
            an_plats = [str(p).lower() for p in (a.get("platforms") or [])]

            plat_overlap = bool(inferred_platforms & set(an_plats))
            if "containers" in an_plats and "containers" not in inferred_platforms and not any("container" in str(e.get("host") or "").lower() or "docker" in str(e.get("raw_log") or "").lower() or "k8s" in str(e.get("raw_log") or "").lower() for e in supporting_events):
                an_status = "Not Applicable (Non-Container Telemetry)"
            elif an_miss:
                if an_obs and (not an_plats or not inferred_platforms or plat_overlap):
                    an_status = f"Partial ({len(an_obs)}/{len(an_req_ids)} DCs)"
                    partial_ans.append(an_id)
                elif an_obs:
                    an_status = f"Not Applicable (Platform: {', '.join(a.get('platforms') or [])})"
                else:
                    an_status = "Insufficient Evidence"
                    not_met_ans.append(an_id)
            elif not an_req_ids:
                an_status = "Candidate (No DC Links)"
                partial_ans.append(an_id)
            elif multi_user_required and len(distinct_users) < 3:
                an_status = "Not Triggered (Single-User Scope)"
                not_met_ans.append(an_id)
            elif "password spray" in str(a.get("name") or "").lower() and len(distinct_users) < 3:
                an_status = "Not Applicable (Single-User Scope)"
                not_met_ans.append(an_id)
            elif ev_cnt < min_events_for_validation:
                an_status = f"Candidate ({ev_cnt}/{min_events_for_validation} Events)"
                partial_ans.append(an_id)
            elif not platform_confirmed and an_plats:
                an_status = "Candidate (DC Met; Platform Unverified)"
                partial_ans.append(an_id)
            elif an_plats and not plat_overlap:
                an_status = f"Not Applicable (Platform: {', '.join(a.get('platforms') or [])})"
            else:
                an_status = "Validated"
                validated_ans.append(an_id)

            an_summary.append({
                "id": an_id,
                "name": a["name"],
                "platforms": a.get("platforms") or [],
                "required_data_components": an_req_ids,
                "observed_data_components": an_obs,
                "missing_data_components": an_miss,
                "analytic_status": an_status,
            })

        # Derive separated Validation Dimensions
        if stix_tech.get("deprecated"):
            status = "Candidate"
            sufficiency = "Partial"
            conf = 42
            an_overall = f"Deprecated Definition ({', '.join(a['id'] for a in an_summary) or 'None'})"
            reason = (
                f"STIX technique {tid} is marked x_mitre_deprecated in ATT&CK v{model['version']}. "
                f"Requires analyst review rather than automatic validation."
            )
            suff_detail = f"Deprecated ATT&CK v{model['version']} entry; {avail_count}/{req_count} DCs observed across {ev_cnt} event(s)."
        elif req_count == 0:
            status = "Candidate"
            sufficiency = "Insufficient" if ev_cnt == 0 else "Partial"
            conf = 45
            an_overall = "No STIX Analytics / Data Components Linked"
            reason = (
                f"Rule {rule_id} referenced {tid} without STIX Data Component links in ATT&CK v{model['version']}; treated as Candidate."
            )
            suff_detail = "No STIX Data Component requirements defined in active bundle."
        elif tid == "T1068" and not any(dc in observed_dc_ids for dc in ("DC0032", "DC0021", "DC0079", "DC0035")):
            status = "Insufficient Evidence"
            sufficiency = "Insufficient"
            conf = 20
            an_overall = "Insufficient Telemetry (Process Creation / Kernel Driver / OS API DCs Missing)"
            reason = (
                f"Insufficient telemetry evidence for {tid}: authentication/logon alone does not indicate "
                f"Exploitation for Privilege Escalation; missing [{', '.join(missing_names)}]."
            )
            suff_detail = f"Missing core exploitation telemetry (DC0032 Process Creation / DC0079 Driver Load / DC0035 Process Access)."
        elif avail_count == 0 or ev_cnt == 0 or (multi_user_required and len(distinct_users) < 3) or (an_summary and not validated_ans and not partial_ans):
            status = "Insufficient Evidence"
            sufficiency = "Insufficient"
            conf = 20
            an_overall = "Insufficient Telemetry (0 Required DCs Observed)" if (avail_count == 0 or ev_cnt == 0) else "Behavioral Scope Not Met (< 3 Users)"
            reason = (
                f"Insufficient telemetry evidence for {tid}: required Data Components "
                f"[{', '.join(missing_names)}] were NOT observed in supporting events."
                if (avail_count == 0 or ev_cnt == 0)
                else f"Insufficient multi-user evidence for Password Spraying {tid}: observed only {len(distinct_users)} user(s)."
            )
            suff_detail = f"Observed 0/{req_count} required Data Components (missing: {', '.join(missing_names) or 'behavioral scope'})."
        elif tid == "T1110.001" and not any("ssh" in str(e.get("raw_log") or "").lower() or "password" in str(e.get("raw_log") or "").lower() for e in supporting_events):
            # Password guessing vs credential stuffing / cached creds cannot be confirmed from generic synthetic auth logs
            status = "Candidate"
            sufficiency = "Partial"
            conf = 58
            an_overall = f"Partial ({len(partial_ans) + len(validated_ans)}/{len(an_summary)} Analytics Matched DC; Guessing Mechanism Unverified)"
            reason = (
                f"Authentication failures match {tid} Data Components [{', '.join(avail_names)}] across {ev_cnt} event(s), "
                f"but telemetry lacks credential/authentication-method detail distinguishing password guessing from benign retries."
            )
            suff_detail = f"{avail_count}/{req_count} DC observed ({ev_cnt} events); password-guessing intent unverified without auth method/MFA logs."
        elif validated_ans and rule_triggered:
            status = "Validated"
            sufficiency = "Sufficient"
            conf = min(96, 76 + min(14, ev_cnt * 2) + (6 if len(stix_tech.get("detection_strategies", [])) else 0))
            det_str = ", ".join(d["id"] for d in stix_tech.get("detection_strategies", [])) or "Rule-Level"
            an_overall = f"Validated ({', '.join(validated_ans)})"
            reason = (
                f"Validated via {det_str} -> [{', '.join(validated_ans)}] with required Data Components "
                f"[{', '.join(avail_names)}] observed across {ev_cnt} incident event(s)."
            )
            suff_detail = f"Sufficient: analytic(s) {', '.join(validated_ans)} satisfied ({ev_cnt} supporting events; platform confirmed: {sorted(inferred_platforms)})."
        elif avail_count > 0 and ev_cnt > 0:
            status = "Candidate"
            sufficiency = "Partial"
            ratio = avail_count / max(req_count, 1)
            conf = int(46 + 24 * ratio)
            if not platform_confirmed and is_synthetic_source:
                an_overall = f"Partial / Unverified Platform ({', '.join(partial_ans or [a['id'] for a in an_summary])})"
                reason = (
                    f"Candidate mapping only: {avail_count}/{req_count} Data Component(s) [{', '.join(avail_names)}] observed across {ev_cnt} event(s), "
                    f"but telemetry originates from generic/synthetic source lacking verified OS platform & full analytic corroboration."
                )
                suff_detail = (
                    f"Partial: DC(s) present ({', '.join(avail_names)}) across {ev_cnt} event(s); "
                    f"platform provenance unverified and no process/logon-session corroboration present."
                )
            else:
                an_overall = f"Partial ({', '.join(partial_ans) or 'Incomplete DC Coverage'})"
                reason = (
                    f"Candidate mapping ({avail_count}/{req_count} Data Components present: [{', '.join(avail_names)}]; "
                    f"missing [{', '.join(missing_names) or 'Full Analytic DCs'}]; supporting events={ev_cnt})."
                )
                suff_detail = (
                    f"Partial: {avail_count}/{req_count} DCs observed ({ev_cnt} events); "
                    f"missing [{', '.join(missing_names) or 'platform/session analytics'}]."
                )
        else:
            status = "Insufficient Evidence"
            sufficiency = "Insufficient"
            conf = 25
            an_overall = "Not Met"
            reason = f"Insufficient evidence across supporting events for {tid}."
            suff_detail = "Required telemetry conditions not met."

        det_summary = [
            {"id": d["id"], "name": d["name"], "analytic_ids": d.get("analytic_ids", [])}
            for d in stix_tech.get("detection_strategies", [])
        ]
        val_evidence = (
            f"Rule: {rule_status} | Analytics: {an_overall} | "
            f"Observed DCs: [{', '.join(avail_names) or 'None'}] | "
            f"Events: {', '.join(dc_supporting_ids[:10]) or 'None'}"
        )

        mappings.append({
            "id": tid,
            "name": stix_tech["name"],
            "tactic": stix_tech.get("tactic") or legacy.get("tactic", "Investigation Needed"),
            "tactic_id": stix_tech.get("tactic_id") or legacy.get("tactic_id", "TA0000"),
            "description": stix_tech.get("description") or legacy.get("description", ""),
            "detection_context": reason,
            "benign_explanations": legacy.get("benign_explanations", [
                "Legitimate administrative maintenance, automated deployment, or scheduled job activity."
            ]),
            "investigation_checklist": legacy.get("investigation_checklist", [
                f"Verify supporting events ({len(dc_supporting_ids)}) against approved change management tickets."
            ]),
            "mitre_version": model["version"],
            "stix_id": stix_tech["stix_id"],
            "revoked": stix_tech.get("revoked", False),
            "revoked_by": stix_tech.get("revoked_by"),
            "resolved_from": resolved_from,
            "deprecated": stix_tech.get("deprecated", False),
            "modified": stix_tech.get("modified"),
            "detection_strategies": det_summary,
            "analytics": an_summary,
            "required_data_components": [
                {"id": d["id"], "name": d["name"]} for d in req_dcs
            ],
            "available_telemetry": avail_names,
            "missing_telemetry": missing_names,
            "supporting_event_ids": dc_supporting_ids,
            "mapping_confidence": conf,
            "rule_validation_status": rule_status,
            "analytic_validation_status": an_overall,
            "validation_status": status,
            "mapping_status": status,
            "evidence_sufficiency": sufficiency,
            "evidence_sufficiency_detail": suff_detail,
            "validation_evidence": val_evidence,
            "reasoning": reason,
        })

    return mappings


def compute_mitre_coverage(
    events: List[Dict[str, Any]],
    alerts: List[Dict[str, Any]],
    rules: Optional[List[Dict[str, Any]]] = None,
    include_deprecated_or_revoked: bool = False,
    version: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Evaluates coverage across every STIX technique using the 5 required coverage states:
      1. Not assessed
      2. Telemetry unavailable
      3. Telemetry available, no detection implemented
      4. Detection implemented, not validated
      5. Detection validated
    """
    model = load_stix_model(version)
    all_dc_by_ext = model.get("dc_by_ext") or {d.get("external_id"): d for d in model.get("data_components", [])}
    observed_dc_map = collect_available_data_components(events, dc_by_ext=all_dc_by_ext)
    observed_dc_ids = set(observed_dc_map.keys())
    has_any_events = len(events) > 0

    # Map rules referencing each technique
    rules_by_tech: Dict[str, List[Dict[str, Any]]] = {}
    for r in (rules or []):
        if not r.get("enabled", True):
            continue
        for raw_tid in (r.get("mitre_techniques") or []):
            tid = resolve_technique_id(raw_tid, model)
            rules_by_tech.setdefault(tid, []).append(r)

    # Map alert evidence mappings per technique
    alerts_by_tech: Dict[str, List[Dict[str, Any]]] = {}
    for al in alerts:
        mappings = al.get("mitre_mappings") or al.get("mitre_tactics") or []
        for m in mappings:
            raw_tid = m.get("id")
            if not raw_tid:
                continue
            tid = resolve_technique_id(raw_tid, model)
            alerts_by_tech.setdefault(tid, []).append({
                "alert_id": al["id"],
                "title": al.get("title"),
                "severity": al.get("severity"),
                "validation_status": m.get("validation_status", "Candidate"),
                "mapping_confidence": m.get("mapping_confidence", 50),
                "available_telemetry": m.get("available_telemetry", []),
                "missing_telemetry": m.get("missing_telemetry", []),
                "supporting_event_ids": m.get("supporting_event_ids", []),
                "reasoning": m.get("reasoning", ""),
            })

    technique_rows: List[Dict[str, Any]] = []
    state_counts = {s: 0 for s in COVERAGE_STATES}

    for tid, tech in sorted(model["techniques"].items()):
        if not include_deprecated_or_revoked and (tech.get("revoked") or tech.get("deprecated")):
            continue

        req_dcs = tech.get("required_data_components", [])
        req_dc_ids = [d["id"] for d in req_dcs]
        avail_dcs = [d for d in req_dcs if d["id"] in observed_dc_ids]
        missing_dcs = [d for d in req_dcs if d["id"] not in observed_dc_ids]

        linked_rules = rules_by_tech.get(tid, [])
        linked_alerts = alerts_by_tech.get(tid, [])
        validated_alerts = [a for a in linked_alerts if a.get("validation_status") == "Validated"]

        if not req_dcs and not linked_rules:
            coverage_state = "Not assessed"
            val_status = "Not Assessed"
        elif validated_alerts:
            coverage_state = "Detection validated"
            val_status = "Validated"
        elif linked_rules:
            if has_any_events and req_dc_ids and not avail_dcs:
                coverage_state = "Telemetry unavailable"
                val_status = "Insufficient Evidence"
            else:
                coverage_state = "Detection implemented, not validated"
                val_status = "Candidate" if linked_alerts else "Implemented (Untriggered)"
        else:
            if not has_any_events:
                coverage_state = "Not assessed"
                val_status = "Not Assessed"
            elif req_dc_ids and len(avail_dcs) > 0:
                coverage_state = "Telemetry available, no detection implemented"
                val_status = "Uncovered Gap"
            else:
                coverage_state = "Telemetry unavailable"
                val_status = "No Required Telemetry"

        state_counts[coverage_state] = state_counts.get(coverage_state, 0) + 1
        legacy = get_mitre_context(tid)

        technique_rows.append({
            "id": tid,
            "stix_id": tech["stix_id"],
            "name": tech["name"],
            "tactic": tech.get("tactic") or "Investigation Needed",
            "tactic_id": tech.get("tactic_id") or "TA0000",
            "description": tech.get("description") or "",
            "platforms": tech.get("platforms") or [],
            "is_subtechnique": bool(tech.get("is_subtechnique")),
            "parent_technique": tech.get("parent_technique"),
            "source_namespace": tech.get("source_namespace") or "mitre-official",
            "revoked": tech.get("revoked", False),
            "revoked_by": tech.get("revoked_by"),
            "deprecated": tech.get("deprecated", False),
            "modified": tech.get("modified"),
            "coverage_state": coverage_state,
            "validation_status": val_status,
            "detection_strategies": tech.get("detection_strategies", []),
            "analytics": tech.get("analytics", []),
            "required_data_components": [{"id": d["id"], "name": d["name"]} for d in req_dcs],
            "legacy_data_sources": tech.get("legacy_data_sources", []),
            "available_telemetry": [
                {"id": d["id"], "name": d["name"], "event_count": observed_dc_map[d["id"]]["event_count"]}
                for d in avail_dcs
            ],
            "missing_telemetry": [{"id": d["id"], "name": d["name"]} for d in missing_dcs],
            "implementing_rules": [{"rule_id": r["rule_id"], "name": r["name"], "severity": r["severity"]} for r in linked_rules],
            "matched_alerts": linked_alerts,
            "alert_count": len(linked_alerts),
            "validated_alert_count": len(validated_alerts),
            "benign_explanations": legacy.get("benign_explanations", []),
            "investigation_checklist": legacy.get("investigation_checklist", []),
        })

    all_techs = model["techniques"].values()
    revoked_techs = sum(1 for t in all_techs if t.get("revoked"))
    deprecated_techs = sum(1 for t in all_techs if t.get("deprecated"))
    active_techs = sum(1 for t in all_techs if not t.get("revoked") and not t.get("deprecated"))
    subtech_count = sum(1 for t in all_techs if t.get("is_subtechnique"))

    imported_counts = {
        "techniques": len(model["techniques"]),
        "active_techniques": active_techs,
        "subtechniques": subtech_count,
        "revoked_techniques": revoked_techs,
        "deprecated_techniques": deprecated_techs,
        "detection_strategies": len(model["detection_strategies"]),
        "analytics": len(model["analytics"]),
        "data_components": len(model["data_components"]),
        "legacy_data_sources": len(model.get("data_sources") or []),
        "tactics": len(model["tactics"]),
    }
    version_meta = model.get("version_meta") or {}
    counts_meta = model.get("counts_meta") or {}
    source_ns = version_meta.get("source_namespace") or "mitre-official"
    is_partial = (
        imported_counts["techniques"] < OFFICIAL_ENTERPRISE_COUNTS_V20_1["techniques"]
        or imported_counts["detection_strategies"] < OFFICIAL_ENTERPRISE_COUNTS_V20_1["detection_strategies"]
        or imported_counts["analytics"] < OFFICIAL_ENTERPRISE_COUNTS_V20_1["analytics"]
        or imported_counts["data_components"] < OFFICIAL_ENTERPRISE_COUNTS_V20_1["data_components"]
    )
    missing_vs_official = {
        k: max(0, OFFICIAL_ENTERPRISE_COUNTS_V20_1[k] - imported_counts[k])
        for k in ("techniques", "detection_strategies", "analytics", "data_components")
    }
    catalogue_disclaimer = (
        "ATT&CK catalogue completeness does not represent detection coverage. "
        "Imported techniques without validated rules or observed telemetry remain unassessed or uncovered."
    )
    if is_partial:
        scope_notes = [
            (
                f"Scoped Enterprise ATT&CK subgraph active (v{model['version']}, namespace={source_ns}): "
                f"{imported_counts['techniques']}/{OFFICIAL_ENTERPRISE_COUNTS_V20_1['techniques']} techniques, "
                f"{imported_counts['detection_strategies']}/{OFFICIAL_ENTERPRISE_COUNTS_V20_1['detection_strategies']} Detection Strategies, "
                f"{imported_counts['analytics']}/{OFFICIAL_ENTERPRISE_COUNTS_V20_1['analytics']} Analytics, and "
                f"{imported_counts['data_components']}/{OFFICIAL_ENTERPRISE_COUNTS_V20_1['data_components']} Data Components imported."
            ),
            (
                f"{missing_vs_official['techniques']} Enterprise techniques, "
                f"{missing_vs_official['detection_strategies']} Detection Strategies, "
                f"{missing_vs_official['analytics']} Analytics, and "
                f"{missing_vs_official['data_components']} Data Components are NOT imported locally and remain unassessed."
            ),
            "Coverage percentages and Navigator layer scores reflect ONLY imported objects — never claim full Enterprise ATT&CK coverage.",
        ]
    else:
        scope_notes = [
            (
                f"Complete Official Enterprise ATT&CK Catalogue active (v{model['version']}, namespace={source_ns}): "
                f"{imported_counts['techniques']} techniques ({active_techs} active, {revoked_techs} revoked, {deprecated_techs} deprecated), "
                f"{imported_counts['detection_strategies']} Detection Strategies, "
                f"{imported_counts['analytics']} Analytics, {imported_counts['data_components']} Data Components, "
                f"and {imported_counts['legacy_data_sources']} legacy Data Sources."
            ),
            catalogue_disclaimer,
        ]

    coverage_scope = {
        "active_dataset_version": model["version"],
        "source_namespace": source_ns,
        "imported_at": version_meta.get("imported_at"),
        "release_date": version_meta.get("release_date") or LATEST_OFFICIAL_RELEASE_DATE,
        "checksum": version_meta.get("checksum"),
        "latest_official_version": LATEST_OFFICIAL_ATTACK_VERSION,
        "latest_official_release_date": LATEST_OFFICIAL_RELEASE_DATE,
        "is_partial_subgraph": is_partial,
        "imported": imported_counts,
        "official_reference": OFFICIAL_ENTERPRISE_COUNTS_V20_1,
        "unimported_or_missing_counts": missing_vs_official,
        "unsupported_or_missing_notes": scope_notes,
    }

    catalogue_stats = {
        "version": model["version"],
        "source_namespace": source_ns,
        "total_stix_objects": int(version_meta.get("object_count") or counts_meta.get("total_objects") or 0),
        "total_techniques": imported_counts["techniques"],
        "active_techniques": active_techs,
        "subtechniques": subtech_count,
        "revoked_techniques": revoked_techs,
        "deprecated_techniques": deprecated_techs,
        "detection_strategies": imported_counts["detection_strategies"],
        "analytics": imported_counts["analytics"],
        "data_components": imported_counts["data_components"],
        "legacy_data_sources": imported_counts["legacy_data_sources"],
        "tactics": imported_counts["tactics"],
        "object_type_counts": counts_meta.get("object_types", {}),
        "relationship_type_counts": counts_meta.get("relationship_types", {}),
    }

    assessed_count = sum(
        v for k, v in state_counts.items() if k != "Not assessed"
    )
    detection_stats = {
        "assessed_techniques": assessed_count,
        "unassessed_techniques": state_counts.get("Not assessed", 0),
        "detection_validated": state_counts.get("Detection validated", 0),
        "detection_implemented_not_validated": state_counts.get("Detection implemented, not validated", 0),
        "telemetry_available_no_detection": state_counts.get("Telemetry available, no detection implemented", 0),
        "telemetry_unavailable": state_counts.get("Telemetry unavailable", 0),
        "observed_data_components": len(observed_dc_ids),
        "state_counts": state_counts,
    }

    return {
        "mitre_version": model["version"],
        "ethical_disclaimer": ETHICAL_DISCLAIMER,
        "catalogue_vs_coverage_disclaimer": catalogue_disclaimer,
        "coverage_states": list(COVERAGE_STATES),
        "coverage_scope": coverage_scope,
        "catalogue_stats": catalogue_stats,
        "detection_stats": detection_stats,
        "summary": {
            "total_techniques": len(technique_rows),
            "total_detection_strategies": len(model["detection_strategies"]),
            "total_analytics": len(model["analytics"]),
            "total_data_components": len(model["data_components"]),
            "total_legacy_data_sources": len(model.get("data_sources") or []),
            "observed_data_components": len(observed_dc_ids),
            "state_counts": state_counts,
        },
        "observed_data_components": list(observed_dc_map.values()),
        "data_components": [
            {
                "id": dc.get("external_id"),
                "stix_id": dc["stix_id"],
                "name": dc["name"],
                "description": dc["description"],
                "observed_events": observed_dc_map.get(dc.get("external_id"), {}).get("event_count", 0),
            }
            for dc in model["data_components"]
        ],
        "detection_strategies": [
            {
                "id": det.get("external_id"),
                "name": det["name"],
                "description": det["description"],
                "analytic_ids": det["raw"].get("x_mitre_analytic_refs", []),
            }
            for det in model["detection_strategies"]
        ],
        "analytics": [
            {
                "id": an.get("external_id"),
                "name": an["name"],
                "description": an["description"],
                "platforms": an["raw"].get("x_mitre_platforms", []),
            }
            for an in model["analytics"]
        ],
        "techniques": technique_rows,
    }


def build_navigator_layer(
    coverage_report: Dict[str, Any],
    layer_name: str = "TraceX Evidence-Driven Detection Coverage",
) -> Dict[str, Any]:
    """Exports MITRE ATT&CK Navigator Layer v4.5 compatible JSON."""
    version = coverage_report.get("mitre_version", "16.1")
    nav_techniques = []
    for t in coverage_report.get("techniques", []):
        state = t.get("coverage_state", "Not assessed")
        det_ids = ", ".join(d["id"] for d in t.get("detection_strategies", [])) or "None"
        an_ids = ", ".join(a["id"] for a in t.get("analytics", [])) or "None"
        missing_dc = ", ".join(m["id"] for m in t.get("missing_telemetry", [])) or "None"
        nav_techniques.append({
            "techniqueID": t["id"],
            "score": NAVIGATOR_SCORES.get(state, 0),
            "color": NAVIGATOR_COLORS.get(state, "#E2E8F0"),
            "comment": (
                f"Coverage: {state} | Validation: {t.get('validation_status')} | "
                f"DET: [{det_ids}] | AN: [{an_ids}] | Missing DC: [{missing_dc}] | "
                f"Alerts: {t.get('alert_count', 0)}"
            ),
            "enabled": True,
            "metadata": [
                {"name": "coverage_state", "value": state},
                {"name": "detection_strategies", "value": det_ids},
                {"name": "analytics", "value": an_ids},
                {"name": "alert_count", "value": str(t.get("alert_count", 0))},
            ],
        })

    return {
        "name": layer_name,
        "versions": {
            "attack": version,
            "navigator": "4.5",
            "layer": "4.5",
        },
        "domain": "enterprise-attack",
        "description": (
            f"Generated by TraceX from STIX dataset v{version}. "
            "Coverage states reflect actual telemetry Data Components and evidence validation."
        ),
        "filters": {"platforms": ["Linux", "Windows", "macOS", "Network", "Identity Provider"]},
        "sorting": 0,
        "layout": {"layout": "side", "aggregateFunction": "max", "showID": True, "showName": True},
        "hideDisabled": False,
        "techniques": nav_techniques,
        "gradient": {
            "colors": ["#E2E8F0", "#FEE2E2", "#FEF3C7", "#DBEAFE", "#BBF7D0"],
            "minValue": 0,
            "maxValue": 4,
        },
        "legendItems": [
            {"label": state, "color": NAVIGATOR_COLORS[state]}
            for state in COVERAGE_STATES
        ],
        "metadata": [
            {"name": "mitre_version", "value": version},
            {"name": "generated_at_utc", "value": _utc_now()},
        ],
    }


def remap_alert_mitre_safe(alert_id: str, target_version: Optional[str] = None) -> Dict[str, Any]:
    """
    Safely remaps an existing historical alert's supporting evidence against a target MITRE ATT&CK
    STIX version WITHOUT modifying the alert's ID, case history, original mapping row, or
    creating duplicate alerts. Stores the new assessment in `alert_mitre_assessments` and
    computes an explicit version diff.
    """
    alert = get_alert_by_id(alert_id)
    if not alert:
        raise ValueError(f"Alert '{alert_id}' not found")

    orig_version = str(alert.get("mitre_version") or "16.1")
    orig_mappings = list(alert.get("mitre_mappings") or alert.get("mitre_tactics") or [])
    active_ver = ensure_stix_initialized() or LATEST_OFFICIAL_ATTACK_VERSION
    target_ver = str(target_version or active_ver).strip().lstrip("vV")

    if not is_valid_attack_version(target_ver):
        raise ValueError(f"Target ATT&CK version '{target_ver}' is invalid or unrecognized.")

    model = load_stix_model(target_ver)
    if not model.get("techniques"):
        raise ValueError(f"Target STIX version '{target_ver}' has no imported objects in local STIX store.")

    now = _utc_now()
    # 1. Preserve original mapping as immutable versioned assessment if not already archived
    existing = {a["mitre_version"]: a for a in get_alert_mitre_assessments(alert_id)}
    if orig_version not in existing:
        save_alert_mitre_assessment(
            alert_id=alert_id,
            mitre_version=orig_version,
            mappings=orig_mappings,
            diff_summary={"baseline": True, "note": f"Preserved original ATT&CK v{orig_version} assessment."},
            created_at=str(alert.get("created_at") or now),
        )

    # 2. Evaluate fresh evidence-driven mapping against target_ver without altering alert row
    supporting_events = list(alert.get("supporting_events") or [])
    candidate_ids = [m.get("id") for m in orig_mappings if m.get("id")]
    new_mappings = map_detection_to_mitre(
        technique_candidates=candidate_ids,
        supporting_events=supporting_events,
        rule_id=str(alert.get("rule_id") or "RULE"),
        min_events_for_validation=min(2, max(1, len(supporting_events))),
        stix_model=model,
    )

    # 3. Compute deterministic technique-by-technique diff between original & target version
    orig_by_id = {m.get("id"): m for m in orig_mappings if m.get("id")}
    new_by_id = {m.get("id"): m for m in new_mappings if m.get("id")}
    tech_diffs: List[Dict[str, Any]] = []
    for tid in sorted(set(orig_by_id.keys()) | set(new_by_id.keys())):
        o_m = orig_by_id.get(tid, {})
        n_m = new_by_id.get(tid, {})
        o_dets = [d.get("id") for d in (o_m.get("detection_strategies") or []) if d.get("id")]
        n_dets = [d.get("id") for d in (n_m.get("detection_strategies") or []) if d.get("id")]
        o_ans = [a.get("id") for a in (o_m.get("analytics") or []) if a.get("id")]
        n_ans = [a.get("id") for a in (n_m.get("analytics") or []) if a.get("id")]
        o_dcs = [d.get("id") for d in (o_m.get("required_data_components") or []) if d.get("id")]
        n_dcs = [d.get("id") for d in (n_m.get("required_data_components") or []) if d.get("id")]
        tech_diffs.append({
            "technique_id": tid,
            "old_status": o_m.get("validation_status", "Unmapped"),
            "new_status": n_m.get("mapping_status") or n_m.get("validation_status", "Unmapped"),
            "old_detection_strategies": o_dets,
            "new_detection_strategies": n_dets,
            "old_analytics": o_ans,
            "new_analytics": n_ans,
            "old_required_dcs": o_dcs,
            "new_required_dcs": n_dcs,
            "old_confidence": o_m.get("mapping_confidence"),
            "new_confidence": n_m.get("mapping_confidence"),
            "changed": (
                o_m.get("validation_status") != (n_m.get("mapping_status") or n_m.get("validation_status"))
                or o_dets != n_dets
                or o_ans != n_ans
                or o_dcs != n_dcs
            ),
        })

    diff_summary = {
        "old_version": orig_version,
        "new_version": target_ver,
        "alert_id_preserved": alert_id,
        "case_id_preserved": alert.get("case_id"),
        "duplicate_alerts_created": 0,
        "technique_diffs": tech_diffs,
    }
    saved = save_alert_mitre_assessment(
        alert_id=alert_id,
        mitre_version=target_ver,
        mappings=new_mappings,
        diff_summary=diff_summary,
        created_at=now,
    )
    all_assessments = get_alert_mitre_assessments(alert_id)
    return {
        "success": True,
        "alert_id": alert_id,
        "case_id": alert.get("case_id"),
        "original_version": orig_version,
        "target_version": target_ver,
        "original_mappings": orig_mappings,
        "new_mappings": new_mappings,
        "diff_summary": diff_summary,
        "saved_assessment": saved,
        "assessments": all_assessments,
    }
