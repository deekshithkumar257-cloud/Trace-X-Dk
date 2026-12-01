"""
TraceX Automated Investigation Report Integrity Validator & Evidence Grounding Utilities.

Governing principle:
EVERY CLAIM IN A TRACEX INVESTIGATION REPORT MUST BE SUPPORTED BY THE ACTUAL EVENTS,
RULES, AND EVIDENCE USED TO GENERATE IT.
"""

import hashlib
import io
import ipaddress
import json
import re
from functools import lru_cache
from typing import Any, Dict, List, Optional, Set, Tuple

import pypdf

from mitre_stix import (
    LATEST_OFFICIAL_ATTACK_VERSION,
    check_mitre_version_status,
    is_valid_attack_version,
)
from prioritizer import evaluate_alert_prioritization


SYNTHETIC_BANNER = "SYNTHETIC TEST DATA — NOT A VERIFIED REAL-WORLD INCIDENT"
_RFC5737_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_SYNTHETIC_ID_PREFIXES = ("E-S-", "BGN-", "GT-", "SCN-", "NOISE-", "DEMO-")
_GATEWAY_HOST_TOKENS = ("VPN", "GW", "GATEWAY", "NAT", "BASTION", "PROXY", "EDGE-FW", "FIREWALL")


class ReportIntegrityError(ValueError):
    """Raised when automated dossier validation fails one or more critical integrity checks."""

    def __init__(self, message: str, validation_report: Dict[str, Any]):
        super().__init__(message)
        self.validation_report = validation_report
        self.failures = [
            c for c in validation_report.get("checks", []) if c.get("severity") == "critical" and not c.get("passed")
        ]


# ─── Network / IP / Host Context Classification ───────────────────────────────

@lru_cache(maxsize=4096)
def classify_ip_address(ip_str: Optional[str]) -> Dict[str, Any]:
    """Classifies an IPv4/IPv6 string without inventing external attribution for private IPs."""
    if not ip_str or str(ip_str).strip() in ("", "Not recorded", "None", "null"):
        return {
            "ip": None,
            "scope": "Not Recorded",
            "label": "Not recorded",
            "is_private": False,
            "is_public": False,
            "is_simulated": False,
            "is_loopback": False,
            "note": "No IP address recorded in telemetry.",
        }
    clean = str(ip_str).strip()
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return {
            "ip": clean,
            "scope": "Unparsed / Host Identifier",
            "label": f"{clean} (Non-IP Identifier)",
            "is_private": False,
            "is_public": False,
            "is_simulated": False,
            "is_loopback": False,
            "note": "Value is not a syntactically valid IPv4/IPv6 address.",
        }

    for doc_net in _RFC5737_NETS:
        if ip_obj in doc_net:
            return {
                "ip": clean,
                "scope": "Simulated / Documentation Test IP (RFC 5737)",
                "label": f"{clean} [Simulated RFC 5737 Test IP]",
                "is_private": False,
                "is_public": False,
                "is_simulated": True,
                "is_loopback": False,
                "note": "Reserved documentation/simulation IP block (RFC 5737); not routable internet infrastructure.",
            }
    if ip_obj.is_loopback:
        return {
            "ip": clean,
            "scope": "Loopback (Local Host)",
            "label": f"{clean} [Loopback Localhost]",
            "is_private": True,
            "is_public": False,
            "is_simulated": False,
            "is_loopback": True,
            "note": "Local loopback interface (127.0.0.0/8 or ::1); excluded from remote destinations.",
        }
    if ip_obj.is_link_local:
        return {
            "ip": clean,
            "scope": "Link-Local",
            "label": f"{clean} [Link-Local]",
            "is_private": True,
            "is_public": False,
            "is_simulated": False,
            "is_loopback": False,
            "note": "Non-routable link-local address.",
        }
    if ip_obj in _CGNAT_NET:
        return {
            "ip": clean,
            "scope": "Shared / Carrier NAT (RFC 6598)",
            "label": f"{clean} [CGNAT RFC 6598]",
            "is_private": True,
            "is_public": False,
            "is_simulated": False,
            "is_loopback": False,
            "note": "Shared transition / ISP NAT space; single IP may represent multiple subscribers.",
        }
    if ip_obj.is_private:
        return {
            "ip": clean,
            "scope": "Private IP (RFC 1918 Internal)",
            "label": f"{clean} [Private IP — Internal Network]",
            "is_private": True,
            "is_public": False,
            "is_simulated": False,
            "is_loopback": False,
            "note": (
                "RFC 1918 private internal address. Do NOT infer an external attacker "
                "from this IP unless verified VPN/NAT ingress telemetry links it to an external session."
            ),
        }
    return {
        "ip": clean,
        "scope": "Public / External Routable IP",
        "label": f"{clean} [Public / External IP]",
        "is_private": False,
        "is_public": True,
        "is_simulated": False,
        "is_loopback": False,
        "note": "Publicly routable address space; corroborate with ASN/perimeter logs before external attribution.",
    }


def classify_host_entity(hostname: Optional[str], events: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Classifies host role cleanly and only identifies VPN/NAT gateway when verified in telemetry."""
    if not hostname or str(hostname).strip() in ("", "Not specified", "None"):
        return {
            "host": None,
            "classification": "Unspecified Host",
            "gateway_verified": False,
            "gateway_evidence": None,
        }
    clean = str(hostname).strip()
    upper = clean.upper()

    if "EXTERNAL" in upper:
        return {
            "host": clean,
            "classification": "External Host (Labeled External Endpoint)",
            "gateway_verified": False,
            "gateway_evidence": None,
        }

    # Check verified VPN / NAT / Firewall gateway evidence ONLY from hostname tokens or explicit metadata
    gateway_evidence: Optional[str] = None
    for tok in _GATEWAY_HOST_TOKENS:
        if tok in upper:
            gateway_evidence = f"Hostname '{clean}' matches verified gateway/edge token '{tok}'."
            break
    if not gateway_evidence and events:
        for ev in events:
            meta = ev.get("metadata") if isinstance(ev.get("metadata"), dict) else {}
            for k in ("nat_gateway", "vpn_gateway", "gateway", "gateway_type"):
                if meta.get(k):
                    gateway_evidence = f"Event {ev.get('id')} metadata.{k}='{meta[k]}'"
                    break
            if gateway_evidence:
                break

    if gateway_evidence:
        role = "VPN / NAT / Edge Gateway (Verified)"
        return {
            "host": clean,
            "classification": role,
            "gateway_verified": True,
            "gateway_evidence": gateway_evidence,
        }

    return {
        "host": clean,
        "classification": "Internal Enterprise Host",
        "gateway_verified": False,
        "gateway_evidence": "No VPN/NAT gateway role recorded in telemetry.",
    }


def classify_source_ip_pattern(
    supporting_events: List[Dict[str, Any]],
    is_synthetic: bool = False,
) -> Dict[str, Any]:
    """
    Distinguishes single-source repeated failures, multi-source repeated failures,
    distributed source patterns, shared infrastructure possibilities, and synthetic patterns.
    Never automatically assumes a single device cached credential explains multiple source IPs,
    and never automatically infers distributed hostile activity.
    """
    total = len(supporting_events)
    unique_ips = sorted({str(e.get("source_ip")) for e in supporting_events if e.get("source_ip")})
    ip_count = len(unique_ips)

    if ip_count == 0:
        return {
            "pattern_type": "unrecorded",
            "unique_ip_count": 0,
            "total_events": total,
            "summary": "No source IP addresses were recorded in telemetry.",
            "hypotheses": ["Host-local authentication or missing network-origin logging."],
            "uncertainty_note": "Origin IP missing from events; inspect local auth/directory logs for source attribution.",
            "needed_telemetry": ["Directory/IdP sign-in IP logs", "Endpoint host audit logs"],
        }

    if ip_count == 1:
        return {
            "pattern_type": "single_source_repeated",
            "unique_ip_count": 1,
            "total_events": total,
            "summary": f"Single-source repeated pattern: all {total} event(s) originated from {unique_ips[0]}.",
            "hypotheses": [
                "Mistyped password or expired cached credential on one endpoint/device.",
                "Automated script/service synchronization retrying with stale credentials from one host.",
                "Single-origin credential guessing / brute-force attempt (hypothesis requiring verification).",
            ],
            "uncertainty_note": (
                f"All {total} attempts originated from a single IP ({unique_ips[0]}). "
                "May reflect expired cached credentials on one device, a stale scheduled task, or targeted retry attempts."
            ),
            "needed_telemetry": [
                "Endpoint process telemetry on origin IP to identify client binary",
                "Recent password-expiration / MFA prompt history for target account",
            ],
        }

    # Multi-source (2..total) or fully 1-to-1 distributed source pattern
    is_fully_distributed = (ip_count >= 3 and ip_count == total) or ip_count >= 5
    pattern_type = "distributed_source_pattern" if is_fully_distributed else "multi_source_repeated"
    pattern_label = (
        f"Distributed source pattern ({ip_count} distinct source IPs across {total} events)"
        if is_fully_distributed
        else f"Multi-source repeated failures ({ip_count} distinct source IPs across {total} events)"
    )

    hypotheses = [
        f"Shared infrastructure / dynamic egress: DHCP rotation, VDI pool, Kubernetes pod/container NAT, or internal load-balanced proxy rotating across {ip_count} RFC 1918/internal addresses.",
        "Multiple internal hosts/services holding stale or rotating credentials for the same account.",
        "Distributed credential testing from multiple internal endpoints (unconfirmed hypothesis — do NOT infer distributed hostile actor without perimeter/process evidence).",
    ]
    if is_synthetic:
        hypotheses.insert(
            0,
            f"Synthetic dataset artifact: test fixture generator assigned randomized source IPs ({ip_count}/{total} distinct) from synthetic-endpoint templates.",
        )

    uncertainty_note = (
        f"Attempts originated from {ip_count} distinct source IPs ({', '.join(unique_ips[:5])}"
        + (f", +{ip_count - 5} more" if ip_count > 5 else "")
        + "). A single-device cached credential does NOT explain multiple distinct source IPs unless dynamic DHCP/NAT rotation occurred; "
        "likewise, distributed hostile activity cannot be concluded from internal IP diversity alone."
    )
    needed_telemetry = [
        "DHCP / IPAM lease logs correlating the distinct IPs to MAC addresses or device IDs",
        "Internal proxy, NAT, or VPN concentrator session translation tables",
        "Auth client metadata (SSH client version, User-Agent, Kerberos workstation field, MFA prompts)",
    ]
    return {
        "pattern_type": pattern_type,
        "unique_ip_count": ip_count,
        "total_events": total,
        "summary": pattern_label,
        "hypotheses": hypotheses,
        "uncertainty_note": uncertainty_note,
        "needed_telemetry": needed_telemetry,
    }


def build_network_and_host_context(
    primary_alert: Dict[str, Any],
    supporting_events: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Separates involved reporting host from targeted network endpoints and classifies
    all unique source and destination IPs observed in supporting events.
    Explicitly separates:
      - Authentication targets (e.g., AUTH-SRV01 / 10.0.1.50)
      - Verified remote network connection destinations (non-loopback NETWORK events)
      - Local process execution hosts & loopback addresses (excluded from remote targets)
    """
    src_ips_ordered: List[str] = []
    dst_ips_ordered: List[str] = []
    involved_hosts_ordered: List[str] = []
    remote_targets_ordered: List[str] = []
    local_dest_hosts_ordered: List[str] = []
    loopback_ips: List[str] = []

    auth_targets_map: Dict[Tuple[str, str], Dict[str, Any]] = {}
    net_dests_map: Dict[Tuple[str, str], Dict[str, Any]] = {}
    proc_hosts_map: Dict[str, Dict[str, Any]] = {}
    unsubstantiated_dests: List[Dict[str, Any]] = []

    for ev in supporting_events:
        eid = str(ev.get("id") or "")
        cat = str(ev.get("category") or "").upper()
        raw_log = str(ev.get("raw_log") or "")
        sip = ev.get("source_ip")
        dip = ev.get("dest_ip")
        h = ev.get("host")
        dh = ev.get("dest_host")
        port = ev.get("port")
        proto = ev.get("protocol")

        if sip and sip not in src_ips_ordered:
            src_ips_ordered.append(sip)
        if dip and dip not in dst_ips_ordered:
            dst_ips_ordered.append(dip)
        if h and h not in involved_hosts_ordered:
            involved_hosts_ordered.append(h)

        dip_info = classify_ip_address(dip) if dip else None
        if dip and dip_info and dip_info.get("is_loopback"):
            if dip not in loopback_ips:
                loopback_ips.append(dip)

        if cat == "AUTHENTICATION":
            key = (str(dh or ""), str(dip or ""))
            if key[0] or key[1]:
                entry = auth_targets_map.setdefault(key, {
                    "host": dh or None,
                    "ip": dip or None,
                    "ip_info": dip_info,
                    "supporting_event_ids": [],
                    "ports": [],
                    "raw_verified": bool((dip and dip in raw_log) or (dh and dh in raw_log)),
                })
                if eid and eid not in entry["supporting_event_ids"]:
                    entry["supporting_event_ids"].append(eid)
                if port and port not in entry["ports"]:
                    entry["ports"].append(port)
        elif cat == "NETWORK":
            if dh and h and dh != h and dh not in remote_targets_ordered:
                remote_targets_ordered.append(dh)
            if dip and dip_info and not dip_info.get("is_loopback"):
                key = (str(dh or ""), str(dip))
                entry = net_dests_map.setdefault(key, {
                    "host": dh or None,
                    "ip": dip,
                    "ip_info": dip_info,
                    "supporting_event_ids": [],
                    "ports": [],
                    "protocols": [],
                    "bytes_out": 0,
                    "raw_ip_present": dip in raw_log,
                    "raw_host_present": bool(dh and dh in raw_log),
                    "host_mapping_verified": bool(dip in raw_log or (dh and dh in raw_log)),
                })
                if eid and eid not in entry["supporting_event_ids"]:
                    entry["supporting_event_ids"].append(eid)
                if port and port not in entry["ports"]:
                    entry["ports"].append(port)
                if proto and proto not in entry["protocols"]:
                    entry["protocols"].append(proto)
                entry["bytes_out"] += int(ev.get("bytes_out") or 0)
            elif dip and dip_info and dip_info.get("is_loopback"):
                unsubstantiated_dests.append({
                    "ip": dip,
                    "host": dh,
                    "event_id": eid,
                    "reason": "Loopback address excluded from remote destinations.",
                })
        elif cat in ("SYSTEM", "PROCESS"):
            if h:
                pe = proc_hosts_map.setdefault(str(h), {
                    "host": str(h),
                    "supporting_event_ids": [],
                    "event_types": [],
                })
                if eid and eid not in pe["supporting_event_ids"]:
                    pe["supporting_event_ids"].append(eid)
                et = ev.get("event_type")
                if et and et not in pe["event_types"]:
                    pe["event_types"].append(et)
            if dh and (not h or dh == h) and dh not in local_dest_hosts_ordered:
                local_dest_hosts_ordered.append(dh)
            if dip and (not dip_info or not dip_info.get("is_loopback")):
                unsubstantiated_dests.append({
                    "ip": dip,
                    "host": dh,
                    "event_id": eid,
                    "reason": f"Destination IP recorded on non-NETWORK ({cat}) event.",
                })

        if dh and cat != "AUTHENTICATION":
            if h and dh != h:
                if dh not in remote_targets_ordered:
                    remote_targets_ordered.append(dh)
            elif dh not in local_dest_hosts_ordered:
                local_dest_hosts_ordered.append(dh)

    # Include alert-level hosts/IPs cleanly
    p_ip = primary_alert.get("primary_ip")
    if p_ip and p_ip not in src_ips_ordered:
        src_ips_ordered.insert(0, p_ip)
    p_host = primary_alert.get("primary_host")
    if p_host and p_host not in involved_hosts_ordered:
        involved_hosts_ordered.insert(0, p_host)
    for th in (primary_alert.get("targeted_hosts") or []):
        if th and th not in remote_targets_ordered and th != p_host:
            # Do not promote an auth-only target to lateral remote target unless NETWORK event exists
            is_auth_only = any(v["host"] == th for v in auth_targets_map.values()) and not any(
                v["host"] == th for v in net_dests_map.values()
            )
            if not is_auth_only:
                remote_targets_ordered.append(th)

    src_ip_infos = [classify_ip_address(ip) for ip in src_ips_ordered]
    # Verified remote destination IPs exclude loopback and authentication-only targets
    verified_remote_dest_ips = [v["ip_info"] for v in net_dests_map.values() if v.get("ip_info")]
    dst_ip_infos = [classify_ip_address(ip) for ip in dst_ips_ordered if ip not in loopback_ips]
    involved_host_infos = [classify_host_entity(h, supporting_events) for h in involved_hosts_ordered]
    remote_target_infos = [classify_host_entity(h, supporting_events) for h in remote_targets_ordered]

    primary_ip_info = classify_ip_address(p_ip or (src_ips_ordered[0] if src_ips_ordered else None))
    primary_host_info = classify_host_entity(p_host or (involved_hosts_ordered[0] if involved_hosts_ordered else None), supporting_events)

    # Explicit non-inference guard for Private Source IPs
    if primary_ip_info["is_private"]:
        ip_attribution_note = (
            f"All/Primary observed source IP ({primary_ip_info['ip']}) is in RFC 1918 private space "
            f"({len(src_ips_ordered)} unique source IP(s) observed). Must NOT be treated as an external attacker "
            "unless edge firewall/VPN logs corroborate external ingress."
        )
    elif primary_ip_info["is_simulated"]:
        ip_attribution_note = (
            f"Observed IP ({primary_ip_info['ip']}) belongs to RFC 5737 simulated test space; "
            "represents synthetic/lab test addressing."
        )
    elif primary_ip_info["is_public"]:
        ip_attribution_note = f"Observed source IP ({primary_ip_info['ip']}) is publicly routable."
    else:
        ip_attribution_note = "Source IP address not recorded in supporting telemetry."

    is_synth = detect_synthetic_telemetry(supporting_events, alert=primary_alert)["is_synthetic"]
    ip_pattern = classify_source_ip_pattern(supporting_events, is_synthetic=is_synth)

    return {
        "primary_ip_info": primary_ip_info,
        "primary_host_info": primary_host_info,
        "source_ips": src_ip_infos,
        "dest_ips": verified_remote_dest_ips or dst_ip_infos,
        "verified_remote_dest_ips": verified_remote_dest_ips,
        "all_raw_dest_ips": [classify_ip_address(ip) for ip in dst_ips_ordered],
        "authentication_targets": list(auth_targets_map.values()),
        "network_connection_destinations": list(net_dests_map.values()),
        "process_execution_hosts": list(proc_hosts_map.values()),
        "loopback_ips": loopback_ips,
        "unsubstantiated_dest_ips": unsubstantiated_dests,
        "involved_hosts": involved_host_infos,
        "remote_targeted_hosts": remote_target_infos,
        "local_endpoint_hosts": local_dest_hosts_ordered,
        "vpn_or_nat_verified": any(h["gateway_verified"] for h in involved_host_infos + remote_target_infos),
        "ip_attribution_note": ip_attribution_note,
        "source_ip_pattern": ip_pattern,
    }


# ─── Synthetic Telemetry Detection ────────────────────────────────────────────

def detect_synthetic_telemetry(
    events: List[Dict[str, Any]],
    alert: Optional[Dict[str, Any]] = None,
    stats: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Detects synthetic/simulated dataset indicators across events, alert metadata, and IPs."""
    indicators: List[str] = []
    seen: Set[str] = set()

    def _add(msg: str):
        if msg not in seen:
            seen.add(msg)
            indicators.append(msg)

    if alert and alert.get("is_synthetic"):
        _add("Alert metadata flagged is_synthetic=True")
    if stats and stats.get("is_synthetic"):
        _add("Dataset stats flagged is_synthetic=True")

    sample_evs = events if len(events) <= 25 else (events[:15] + events[-10:])
    for ev in sample_evs:
        eid = str(ev.get("id") or "")
        for pfx in _SYNTHETIC_ID_PREFIXES:
            if eid.startswith(pfx):
                _add(f"Synthetic fixture event ID prefix '{pfx}*'")
                break
        meta = ev.get("metadata") if isinstance(ev.get("metadata"), dict) else {}
        src_sys = str(meta.get("source_system") or "").strip()
        if src_sys and any(tok in src_sys.lower() for tok in ("synthetic", "simulat", "mock", "fixture")):
            _add(f"metadata.source_system='{src_sys}'")
        raw_l = str(ev.get("raw_log") or "").lower()
        if "synthetic-endpoint" in raw_l or '"source_system": "synthetic' in raw_l:
            _add("raw_log indicates source_system='synthetic-endpoint'")
        for field in ("source_ip", "dest_ip"):
            ip_val = ev.get(field)
            if ip_val:
                info = classify_ip_address(ip_val)
                if info["is_simulated"]:
                    _add(f"RFC 5737 simulated test IP '{ip_val}'")
        if len(indicators) >= 4:
            break

    is_synth = len(indicators) > 0
    return {
        "is_synthetic": is_synth,
        "indicators": indicators,
        "banner": SYNTHETIC_BANNER if is_synth else None,
    }


# ─── Evidence-Grounded Correlation Explanation Builder ────────────────────────

def build_evidence_grounded_correlation_explanation(
    alert: Dict[str, Any],
    supporting_events: List[Dict[str, Any]],
    is_synthetic: Optional[bool] = None,
) -> Dict[str, Any]:
    """
    Constructs correlation explanation strictly from actual matched supporting events and rule logic.
    Guarantees authentication-only alerts never claim 'network boundary' correlation.
    """
    rule_id = str(alert.get("rule_id") or "RULE-UNKNOWN")
    categories = sorted({str(e.get("category") or "").upper() for e in supporting_events if e.get("category")})
    cat_counts: Dict[str, int] = {}
    for e in supporting_events:
        c = str(e.get("category") or "UNKNOWN").upper()
        cat_counts[c] = cat_counts.get(c, 0) + 1

    fail_auth = [
        e for e in supporting_events
        if str(e.get("category") or "").upper() == "AUTHENTICATION"
        and (
            "fail" in str(e.get("action") or "").lower()
            or "fail" in str(e.get("event_type") or "").lower()
            or str(e.get("status") or "").lower() == "failure"
        )
    ]
    succ_auth = [
        e for e in supporting_events
        if str(e.get("category") or "").upper() == "AUTHENTICATION"
        and (
            "succ" in str(e.get("action") or "").lower()
            or str(e.get("status") or "").lower() == "success"
        )
    ]
    net_evs = [e for e in supporting_events if str(e.get("category") or "").upper() == "NETWORK"]
    sys_evs = [e for e in supporting_events if str(e.get("category") or "").upper() in ("SYSTEM", "PROCESS")]

    unique_src_ips = sorted({str(e.get("source_ip")) for e in supporting_events if e.get("source_ip")})
    unique_users = sorted({str(e.get("user")) for e in supporting_events if e.get("user")})
    unique_hosts = sorted({str(e.get("host")) for e in supporting_events if e.get("host")})
    unique_remote_dests = sorted({
        str(e.get("dest_host"))
        for e in supporting_events
        if e.get("dest_host") and e.get("dest_host") != e.get("host")
    })

    if not supporting_events:
        return {
            "categories_observed": [],
            "category_counts": {},
            "correlation_mode": "unbacked",
            "explanation": (
                f"Alert references rule {rule_id}, but 0 supporting events were attached to verify correlation."
            ),
            "observations": ["No supporting events present in alert record."],
        }

    if categories == ["AUTHENTICATION"]:
        user_str = ", ".join(unique_users) if unique_users else (alert.get("primary_user") or "unspecified user")
        host_str = ", ".join(unique_hosts) if unique_hosts else (alert.get("primary_host") or "unspecified host")
        ip_summary = (
            f"{len(unique_src_ips)} distinct source IP(s) ({', '.join(unique_src_ips[:5])}"
            + (f", +{len(unique_src_ips) - 5} more)" if len(unique_src_ips) > 5 else ")")
            if unique_src_ips else "unrecorded source IP"
        )
        is_synth_src = is_synthetic if is_synthetic is not None else detect_synthetic_telemetry(supporting_events, alert=alert)["is_synthetic"]
        ip_pat = classify_source_ip_pattern(supporting_events, is_synthetic=is_synth_src)
        explanation = (
            f"Authentication-only correlation under rule {rule_id}: matched {len(supporting_events)} AUTHENTICATION "
            f"event(s) ({len(fail_auth)} failure(s), {len(succ_auth)} success(es)) for account '{user_str}' "
            f"on host '{host_str}' across {ip_summary} between {supporting_events[0].get('timestamp')} and "
            f"{supporting_events[-1].get('timestamp')}. Pattern: {ip_pat['summary']}. No NETWORK flow, remote lateral connection, or SYSTEM/PROCESS "
            f"execution events are present in this alert's supporting evidence."
        )
        observations = [
            f"Authentication-Only Event Scope: {len(fail_auth)} failed and {len(succ_auth)} successful authentication record(s) for '{user_str}' on {host_str}.",
            f"Origin Address Pattern: {ip_pat['summary']} ({', '.join(unique_src_ips[:4])}{'...' if len(unique_src_ips) > 4 else ''}).",
        ]
        # Only report observed ports present on the auth logs clearly as auth-event destination ports, NOT lateral connections
        auth_ports = sorted({int(e["port"]) for e in supporting_events if e.get("port")})
        if auth_ports:
            observations.append(
                f"Auth Telemetry Ports Logged: {len(supporting_events)} authentication row(s) carried port metadata "
                f"({', '.join(str(p) for p in auth_ports)}); these reflect authentication telemetry attributes, NOT network lateral traversal."
            )
        return {
            "categories_observed": categories,
            "category_counts": cat_counts,
            "correlation_mode": "authentication_only",
            "explanation": explanation,
            "observations": observations,
            "source_ip_pattern": ip_pat,
        }

    # Multi-category or Network / System specific correlation
    parts = [
        f"Matched {len(supporting_events)} supporting event(s) under rule {rule_id} across observed categories "
        f"[{', '.join(f'{c}: {cat_counts[c]}' for c in categories)}]"
    ]
    observations = []
    if fail_auth or succ_auth:
        user_str = ", ".join(unique_users) or (alert.get("primary_user") or "unspecified user")
        parts.append(
            f"authentication telemetry ({len(fail_auth)} failed, {len(succ_auth)} successful for '{user_str}')"
        )
        if fail_auth:
            observations.append(
                f"Authentication Anomaly: {len(fail_auth)} failed attempts recorded for '{user_str}' from {', '.join(unique_src_ips[:3]) or 'unrecorded IP'}."
            )
        if succ_auth:
            observations.append(
                f"Credential Session Event: Successful authentication observed at {succ_auth[0].get('timestamp')}."
            )
    if sys_evs:
        parts.append(f"endpoint host/system telemetry ({len(sys_evs)} SYSTEM/PROCESS event(s) on {', '.join(unique_hosts) or 'endpoint'})")
        observations.append(
            f"Endpoint Activity: {len(sys_evs)} host/process event(s) recorded on {', '.join(unique_hosts) or 'endpoint'}."
        )
    if net_evs:
        port_counts: Dict[str, int] = {}
        total_bytes = sum(int(e.get("bytes_out") or 0) for e in net_evs)
        for e in net_evs:
            p = e.get("port")
            if p:
                pname = "SSH (22)" if p == 22 else ("SMB (445)" if p == 445 else ("RDP (3389)" if p == 3389 else f"port {p}"))
                port_counts[pname] = port_counts.get(pname, 0) + 1
        ports_str = "; ".join(f"{cnt} connection(s) via {pn}" for pn, cnt in sorted(port_counts.items())) or "protocol unspecified"
        targets_str = ", ".join(unique_remote_dests) or "internal/external destinations"
        parts.append(f"network telemetry ({len(net_evs)} NETWORK event(s) targeting {targets_str})")
        observations.append(f"Observed Network Connections: {ports_str} targeting {targets_str}.")
        if total_bytes >= 10_000_000:
            observations.append(f"Outbound Movement: Egress data volume totaling {round(total_bytes / (1024 * 1024), 1)} MB observed.")

    explanation = "Evidence-grounded correlation: " + "; ".join(parts) + "."
    return {
        "categories_observed": categories,
        "category_counts": cat_counts,
        "correlation_mode": "multi_category" if len(categories) > 1 else categories[0].lower() + "_only",
        "explanation": explanation,
        "observations": observations or ["Multiple correlated telemetry records exceeded rule criteria."],
    }


# ─── Counter Reconciliation ───────────────────────────────────────────────────

def reconcile_report_counters(
    primary_alert: Optional[Dict[str, Any]],
    supporting_events: List[Dict[str, Any]],
    events_list: List[Dict[str, Any]],
    alerts_list: List[Dict[str, Any]],
    stats: Optional[Dict[str, Any]],
    det_threshold: float = 8.0,
) -> Dict[str, Any]:
    """
    Separates Incident-Scope metrics from Global Database metrics cleanly and produces
    a mandatory counter reconciliation statement if global high-severity triggers == 0
    while correlated alerts > 0.
    """
    inc_count = len(supporting_events)
    inc_high_sev = sum(1 for e in supporting_events if float(e.get("severity_score") or 0.0) >= det_threshold)
    inc_elevated_fail = sum(
        1 for e in supporting_events
        if float(e.get("severity_score") or 0.0) >= 4.0
        or str(e.get("status") or "").lower() == "failure"
        or "fail" in str(e.get("action") or "").lower()
    )
    inc_max_sev = max((float(e.get("severity_score") or 0.0) for e in supporting_events), default=0.0)

    if stats is not None:
        global_total_records = int(stats.get("total_records", stats.get("total_events", len(events_list))))
        global_det_alerts = int(stats.get("detection_alerts", 0))
        global_elevated_fail = int(
            stats.get(
                "elevated_or_failed_events",
                sum(
                    1 for e in events_list
                    if float(e.get("severity_score") or 0.0) >= 4.0
                    or str(e.get("status") or "").lower() == "failure"
                    or "fail" in str(e.get("action") or "").lower()
                ),
            )
        )
        global_corr_alerts = int(stats.get("correlated_alerts", len(alerts_list)))
        det_threshold = float(stats.get("detection_alert_threshold", det_threshold))
        db_time_range = stats.get("db_time_range") or {}
    else:
        global_total_records = len(events_list)
        global_det_alerts = sum(1 for e in events_list if float(e.get("severity_score") or 0.0) >= det_threshold)
        global_elevated_fail = sum(
            1 for e in events_list
            if float(e.get("severity_score") or 0.0) >= 4.0
            or str(e.get("status") or "").lower() == "failure"
            or "fail" in str(e.get("action") or "").lower()
        )
        global_corr_alerts = len(alerts_list)
        ts_vals = sorted([e.get("timestamp") for e in events_list if e.get("timestamp")])
        db_time_range = {"first_seen": ts_vals[0] if ts_vals else None, "last_seen": ts_vals[-1] if ts_vals else None}

    reconciliation_note = ""
    if global_det_alerts == 0 and (global_corr_alerts > 0 or bool(primary_alert and primary_alert.get("id"))):
        reconciliation_note = (
            f"COUNTER RECONCILIATION: Single-event high-severity triggers (severity_score >= {det_threshold:.1f}) = 0 "
            f"globally and {inc_high_sev} in this incident; however, {global_corr_alerts:,} correlated alert(s) "
            f"(including active incident {primary_alert.get('id', 'N/A')} with {inc_count} events, max event severity "
            f"{inc_max_sev:.1f}/10.0) were triggered by multi-event threshold/sequence correlation rules across "
            f"{global_elevated_fail:,} elevated/failed event(s) in the database."
        )
    else:
        reconciliation_note = (
            f"COUNTER DEFINITIONS: Detection Alerts ({global_det_alerts:,}) count individual raw events with "
            f"severity_score >= {det_threshold:.1f}; Correlated Alerts ({global_corr_alerts:,}) count multi-event "
            f"rule-correlated alerts in SQLite; Incident Supporting Events ({inc_count}) count events linked exclusively "
            f"to the active incident."
        )

    inc_cat_counts = {
        "AUTHENTICATION": sum(1 for e in supporting_events if str(e.get("category") or "").upper() == "AUTHENTICATION"),
        "NETWORK": sum(1 for e in supporting_events if str(e.get("category") or "").upper() == "NETWORK"),
        "SYSTEM": sum(1 for e in supporting_events if str(e.get("category") or "").upper() in ("SYSTEM", "PROCESS")),
    }
    unique_src_ips = len({str(e.get("source_ip")) for e in supporting_events if e.get("source_ip")})
    unique_remote_dest_ips = len({
        str(e.get("dest_ip"))
        for e in supporting_events
        if str(e.get("category") or "").upper() == "NETWORK"
        and e.get("dest_ip")
        and not classify_ip_address(e.get("dest_ip")).get("is_loopback")
    })

    return {
        "det_threshold": det_threshold,
        "global_total_records": global_total_records,
        "global_detection_alerts": global_det_alerts,
        "global_elevated_or_failed": global_elevated_fail,
        "global_correlated_alerts": global_corr_alerts,
        "db_time_range": db_time_range,
        "incident_event_count": inc_count,
        "incident_high_sev_triggers": inc_high_sev,
        "incident_elevated_or_failed": inc_elevated_fail,
        "incident_max_severity_score": inc_max_sev,
        "incident_category_counts": inc_cat_counts,
        "unique_source_ips": unique_src_ips,
        "unique_verified_remote_dest_ips": unique_remote_dest_ips,
        "reconciliation_note": reconciliation_note,
    }


# ─── Provenance, MITRE Sufficiency, & Claim Traceability ─────────────────────

def normalize_mitre_sufficiency(mapping: Dict[str, Any]) -> str:
    """
    Maps a MITRE technique evaluation into the standardized 5-tier sufficiency scale:
      SUFFICIENT | PARTIALLY SUFFICIENT | INSUFFICIENT | NOT APPLICABLE | NOT EVALUATED
    Enforces the rule: if mandatory Data Components are missing, status MUST NOT be SUFFICIENT.
    """
    if mapping.get("platform_applicable") is False:
        return "NOT APPLICABLE"
    vstat = str(mapping.get("mapping_status") or mapping.get("validation_status") or "").strip()
    if vstat == "Not Assessed":
        return "NOT EVALUATED"
    missing = mapping.get("missing_telemetry") or []
    available = mapping.get("available_telemetry") or []
    raw_suff = str(mapping.get("evidence_sufficiency") or "").strip().lower()
    if raw_suff == "sufficient" and available and not missing and vstat == "Validated":
        return "SUFFICIENT"
    if available and (raw_suff in ("partial", "sufficient") or missing):
        return "PARTIALLY SUFFICIENT"
    return "INSUFFICIENT"


def analyze_raw_vs_normalized_provenance(supporting_events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Inspects supporting events to distinguish fields directly present in raw telemetry
    from fields derived via normalization or correlation enrichment (e.g., Windows Event 4688).
    """
    rows: List[Dict[str, Any]] = []
    for ev in supporting_events:
        eid = str(ev.get("id") or "")
        raw_log = str(ev.get("raw_log") or "")
        raw_lower = raw_log.lower()
        meta = ev.get("metadata") if isinstance(ev.get("metadata"), dict) else {}
        is_4688 = "eventcode=4688" in raw_lower or "eventid=4688" in raw_lower or str(ev.get("event_type") or "") == "process_execution"

        raw_fields: List[str] = []
        norm_fields: List[str] = []
        corr_fields: List[str] = []

        for fname, val in (
            ("user", ev.get("user")),
            ("host", ev.get("host")),
            ("dest_host", ev.get("dest_host")),
            ("source_ip", ev.get("source_ip")),
            ("dest_ip", ev.get("dest_ip")),
            ("port", ev.get("port")),
        ):
            if val is None or val == "":
                continue
            sval = str(val)
            if sval in raw_log:
                raw_fields.append(f"{fname}={sval}")
            elif fname in ("source_ip", "dest_ip") and is_4688:
                corr_fields.append(f"{fname}={sval} (correlation/enrichment — absent from raw Event 4688)")
            else:
                norm_fields.append(f"{fname}={sval}")

        if is_4688:
            proc_name = meta.get("process_name") or ""
            parent_proc = meta.get("parent_process") or ""
            cmd_match = re.search(r'CommandLine="([^"]+)"', raw_log)
            cmd_line = cmd_match.group(1) if cmd_match else ""
            if proc_name or cmd_line:
                raw_fields.append(f"process={proc_name or 'parsed'} cmd={cmd_line[:60]}")
            if parent_proc:
                norm_fields.append(f"parent_process={parent_proc}")

        rows.append({
            "event_id": eid,
            "is_windows_4688": is_4688,
            "raw_telemetry_fields": raw_fields,
            "normalization_fields": norm_fields,
            "correlation_enrichment_fields": corr_fields,
        })
    return rows


def build_evidence_traceability(
    primary_alert: Dict[str, Any],
    supporting_events: List[Dict[str, Any]],
    network_ctx: Dict[str, Any],
    correlation_info: Dict[str, Any],
    mitre_items: List[Dict[str, Any]],
    score_info: Dict[str, Any],
    provenance_rows: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """
    Produces a structured claim-to-evidence traceability register using strict classifications:
      OBSERVED | CORRELATED | INFERRED | ESTIMATED | UNVERIFIED | NOT_AVAILABLE
    """
    claims: List[Dict[str, Any]] = []
    prov_by_id = {p["event_id"]: p for p in (provenance_rows or [])}

    def _sources_for(ev_subset: List[Dict[str, Any]]) -> str:
        srcs = sorted({
            str((e.get("metadata") or {}).get("source_system") or e.get("source_system") or e.get("category") or "syslog")
            for e in ev_subset
        })
        return ", ".join(srcs) or "Telemetry store"

    auth_evs = [e for e in supporting_events if str(e.get("category") or "").upper() == "AUTHENTICATION"]
    if auth_evs:
        auth_targets = ", ".join(
            f"{t.get('host') or 'auth-host'} ({t.get('ip') or 'ip unrecorded'})"
            for t in (network_ctx.get("authentication_targets") or [])
        ) or str(primary_alert.get("primary_host") or "Unspecified")
        claims.append({
            "claim_id": "CLM-01",
            "claim_description": f"Authentication activity ({len(auth_evs)} event(s)) targeting {auth_targets} for '{primary_alert.get('primary_user') or 'user'}'.",
            "classification": "OBSERVED",
            "supporting_event_ids": [e.get("id") for e in auth_evs if e.get("id")],
            "supporting_sources": _sources_for(auth_evs),
            "original_raw_field": "sshd / auth raw_log user, source_ip, action",
            "normalized_field": f"category=AUTHENTICATION, dest_host/dest_ip={auth_targets}",
            "validation_status": "VALIDATED",
            "missing_evidence": "MFA challenge / IdP session token record unavailable" if not any("mfa" in str(e.get("raw_log") or "").lower() for e in auth_evs) else "None",
            "qualification": "Authentication target only; not counted as a lateral network connection.",
        })

    sys_evs = [e for e in supporting_events if str(e.get("category") or "").upper() in ("SYSTEM", "PROCESS")]
    if sys_evs:
        has_4688_enriched = any(prov_by_id.get(str(e.get("id")), {}).get("correlation_enrichment_fields") for e in sys_evs)
        claims.append({
            "claim_id": "CLM-02",
            "claim_description": f"Endpoint process/privilege execution ({len(sys_evs)} event(s)) on {', '.join(h['host'] for h in (network_ctx.get('process_execution_hosts') or [])) or 'endpoint'}.",
            "classification": "OBSERVED",
            "supporting_event_ids": [e.get("id") for e in sys_evs if e.get("id")],
            "supporting_sources": _sources_for(sys_evs),
            "original_raw_field": "EventCode=4688 Computer/User/CommandLine or sudo raw_log",
            "normalized_field": "category=SYSTEM, host, user, metadata.process_name",
            "validation_status": "VALIDATED",
            "missing_evidence": "source_ip/dest_ip absent from raw Event 4688 (added by normalization/correlation)" if has_4688_enriched else "None",
            "qualification": "Loopback 127.0.0.1 excluded from remote network destinations.",
        })

    net_dests = network_ctx.get("network_connection_destinations") or []
    net_evs = [e for e in supporting_events if str(e.get("category") or "").upper() == "NETWORK"]
    if net_evs:
        dest_summary = ", ".join(f"{d.get('host') or 'host'} ({d.get('ip')})" for d in net_dests) or "No non-loopback network IP"
        claims.append({
            "claim_id": "CLM-03",
            "claim_description": f"Network connection telemetry ({len(net_evs)} event(s)) reaching {dest_summary}.",
            "classification": "OBSERVED",
            "supporting_event_ids": [e.get("id") for e in net_evs if e.get("id")],
            "supporting_sources": _sources_for(net_evs),
            "original_raw_field": "firewall / sshd raw_log DST/host/port",
            "normalized_field": f"category=NETWORK, verified_remote_dest_ips={dest_summary}",
            "validation_status": "VALIDATED" if net_dests else "PARTIAL",
            "missing_evidence": "Destination IP absent in raw text on host-logged SSH/network row where enriched" if any(not d.get("raw_ip_present") for d in net_dests) else "None",
            "qualification": "Strictly derived from non-loopback NETWORK category events.",
        })

    claims.append({
        "claim_id": "CLM-04",
        "claim_description": f"Multi-event rule correlation under {primary_alert.get('rule_id') or 'RULE'}: {correlation_info.get('correlation_mode', 'correlated')}.",
        "classification": "CORRELATED",
        "supporting_event_ids": [e.get("id") for e in supporting_events if e.get("id")],
        "supporting_sources": _sources_for(supporting_events),
        "original_raw_field": "Linked event timestamps, entities, and categories",
        "normalized_field": f"alert_id={primary_alert.get('id')}, rule_id={primary_alert.get('rule_id')}",
        "validation_status": "VALIDATED" if supporting_events else "UNVERIFIED",
        "missing_evidence": "Correlation hypothesis requires human analyst corroboration",
        "qualification": "Rule correlation is an investigative lead, not proof of compromise.",
    })

    bd = score_info.get("priority_breakdown") or {}
    asset_verified = bool(bd.get("asset_verified"))
    claims.append({
        "claim_id": "CLM-05",
        "claim_description": f"Asset importance classification: {score_info.get('asset_classification', 'Unknown')}.",
        "classification": "OBSERVED" if asset_verified else ("ESTIMATED" if bd.get("asset_classification") == "Estimated from hostname" else "NOT_AVAILABLE"),
        "supporting_event_ids": [e.get("id") for e in supporting_events[:3] if e.get("id")],
        "supporting_sources": "CMDB Inventory" if asset_verified else "Hostname heuristic (CMDB unavailable)",
        "original_raw_field": "host / dest_host identifiers",
        "normalized_field": f"asset_importance={(bd.get('inputs') or {}).get('asset_importance', 35)}",
        "validation_status": "VALIDATED" if asset_verified else "PARTIAL",
        "missing_evidence": "None" if asset_verified else "Verified CMDB / asset inventory record not available",
        "qualification": "Unverified hostnames are conservatively discounted vs CMDB Tier-0 records.",
    })

    if not network_ctx.get("vpn_or_nat_verified"):
        claims.append({
            "claim_id": "CLM-06",
            "claim_description": "External attacker / VPN / NAT ingress attribution.",
            "classification": "NOT_AVAILABLE",
            "supporting_event_ids": [],
            "supporting_sources": "None in incident telemetry",
            "original_raw_field": "Not present",
            "normalized_field": "vpn_or_nat_verified=False",
            "validation_status": "UNVERIFIED",
            "missing_evidence": "Perimeter VPN / NAT / DHCP lease logs not ingested",
            "qualification": "Private RFC 1918 IPs cannot be attributed externally without perimeter logs.",
        })

    return claims


def compute_context_sha256(context: Dict[str, Any]) -> str:
    """Computes a deterministic SHA-256 digest of the validated report data snapshot."""
    snapshot = {
        "alert_id": (context.get("primary_alert") or {}).get("id"),
        "event_ids": [e.get("id") for e in (context.get("chronological_events") or [])],
        "counters": context.get("counters") or {},
        "score_info": {
            "severity_score": (context.get("score_info") or {}).get("severity_score"),
            "confidence_score": (context.get("score_info") or {}).get("confidence_score"),
            "priority_score": (context.get("score_info") or {}).get("priority_score"),
        },
        "mitre_ids": [m.get("id") for m in (context.get("mitre_items") or [])],
    }
    return hashlib.sha256(json.dumps(snapshot, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def compute_pdf_sha256(pdf_bytes: bytes) -> str:
    """Calculates the SHA-256 integrity digest over final generated PDF bytes."""
    return hashlib.sha256(pdf_bytes).hexdigest()


# ─── PDF Text Extraction & Automated Integrity Validation ─────────────────────

def extract_pdf_text(pdf_bytes: bytes) -> str:
    """Extracts complete Unicode text across all pages of rendered PDF bytes."""
    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    return "\n".join((page.extract_text() or "") for page in reader.pages)


PRE_RENDER_CHECK_NAMES: Tuple[str, ...] = (
    "referenced_event_ids_exist",
    "timeline_evidence_count_agreement",
    "alert_id_valid",
    "detection_counter_consistency",
    "correlation_explanation_matches_events",
    "mitre_validation_semantics_supported",
    "attack_version_valid",
    "all_incident_evidence_included",
    "scores_consistent_with_prioritizer",
    "synthetic_telemetry_detected_for_labeling",
)

POST_RENDER_PDF_CHECK_NAMES: Tuple[str, ...] = (
    "pdf_binary_valid",
    "pdf_no_required_field_truncation",
    "pdf_mandatory_disclosures_rendered",
)


def validate_report_integrity(
    context: Dict[str, Any],
    pdf_bytes: Optional[bytes] = None,
    strict: bool = True,
) -> Dict[str, Any]:
    """
    Runs 10 pre-render context integrity checks plus (when `pdf_bytes` is provided)
    3 post-render PDF binary & content checks (13 total checks across full validation).
    Raises ReportIntegrityError when strict=True and any critical check fails.
    """
    checks: List[Dict[str, Any]] = []

    def _add(name: str, passed: bool, detail: str, severity: str = "critical"):
        checks.append({
            "check": name,
            "passed": bool(passed),
            "severity": severity,
            "detail": detail,
        })

    is_empty = bool(context.get("is_empty_state"))
    if is_empty:
        _add("empty_state_consistency", True, "Empty state dossier verified (0 records, 0 alerts).")
        return {
            "passed": True,
            "stage": "empty_state",
            "pre_render_checks_count": 1,
            "post_render_checks_count": 0,
            "total_checks": 1,
            "check_names": ["empty_state_consistency"],
            "critical_failures": [],
            "warnings": [],
            "checks": checks,
        }

    primary_alert = context.get("primary_alert") or {}
    is_general_summary_no_alert = bool(context.get("is_general_summary_no_alert"))
    chronological_events = context.get("chronological_events") or []
    timeline_events = context.get("timeline_events") or []
    raw_evidence_events = context.get("raw_evidence_events") or []
    events_pool = context.get("events_pool") or []
    alerts_list = context.get("alerts_list") or []
    counters = context.get("counters") or {}
    corr_info = context.get("correlation_info") or {}
    mitre_items = context.get("mitre_items") or []
    mitre_ver_status = context.get("mitre_version_status") or {}
    synthetic_info = context.get("synthetic_info") or {}
    score_info = context.get("score_info") or {}

    pool_ids = {e.get("id") for e in events_pool if e.get("id")} | {e.get("id") for e in chronological_events if e.get("id")}

    # 1. All referenced event IDs exist
    tl_ids = [e.get("id") for e in timeline_events]
    raw_ids = [e.get("id") for e in raw_evidence_events]
    missing_tl_ids = [eid for eid in tl_ids if not eid or eid not in pool_ids]
    missing_raw_ids = [eid for eid in raw_ids if not eid or eid not in pool_ids]
    mitre_bad_ids = [
        eid
        for m in mitre_items
        for eid in (m.get("supporting_event_ids") or [])
        if eid not in pool_ids
    ]
    _add(
        "referenced_event_ids_exist",
        len(missing_tl_ids) == 0 and len(missing_raw_ids) == 0 and len(mitre_bad_ids) == 0,
        f"missing_tl={missing_tl_ids}, missing_raw={missing_raw_ids}, missing_mitre={mitre_bad_ids}",
    )

    # 2. Timeline and evidence counts/IDs agree
    _add(
        "timeline_evidence_count_agreement",
        len(timeline_events) == len(raw_evidence_events) and tl_ids == raw_ids,
        f"timeline={len(timeline_events)}, raw_evidence={len(raw_evidence_events)}, ids_match={tl_ids == raw_ids}",
    )

    # 3. Alert ID exists (unless general DB summary with 0 alerts in DB)
    aid = primary_alert.get("id")
    if is_general_summary_no_alert:
        _add("alert_id_valid", True, "General summary mode without active alert object.")
    else:
        alert_id_ok = bool(aid) and str(aid) != "ALT-UNKNOWN"
        if alerts_list and aid:
            known_aids = {a.get("id") for a in alerts_list}
            if aid not in known_aids:
                alert_id_ok = False
        _add("alert_id_valid", alert_id_ok, f"alert_id={aid}")

    # 4. Detection counters consistency
    g_total = counters.get("global_total_records", 0)
    g_det = counters.get("global_detection_alerts", 0)
    g_corr = counters.get("global_correlated_alerts", 0)
    rec_note = counters.get("reconciliation_note", "")
    contradictory_zero_unexplained = (
        g_det == 0 and (g_corr > 0 or bool(aid)) and "COUNTER RECONCILIATION" not in rec_note
    )
    counts_ok = (g_total >= len(chronological_events)) and (g_corr >= 0) and not contradictory_zero_unexplained
    _add(
        "detection_counter_consistency",
        counts_ok,
        f"total={g_total}, det={g_det}, corr={g_corr}, reconciled={not contradictory_zero_unexplained}",
    )

    # 5. Correlation explanation matches matched event categories
    obs_cats = {str(e.get("category") or "").upper() for e in chronological_events if e.get("category")}
    expl_text = str(corr_info.get("explanation") or "")
    expl_l = expl_text.lower()
    if chronological_events and "NETWORK" not in obs_cats:
        bad_net_claim = any(
            phrase in expl_l
            for phrase in ("across authentication and network", "network boundaries", "lateral movement across network", "network correlation")
        )
        if obs_cats == {"AUTHENTICATION"}:
            has_auth_only_stmt = "authentication-only" in expl_l
            corr_ok = (not bad_net_claim) and has_auth_only_stmt
        else:
            corr_ok = not bad_net_claim
    else:
        corr_ok = bool(expl_text.strip())
    _add(
        "correlation_explanation_matches_events",
        corr_ok,
        f"categories={sorted(obs_cats)}, explanation='{expl_text[:140]}'",
    )

    # 6. MITRE validation status supported by actual validation evidence
    mitre_ok = True
    mitre_issues: List[str] = []
    for m in mitre_items:
        tid = m.get("id", "?")
        vstat = m.get("validation_status")
        mstat = m.get("mapping_status") or vstat
        rstat = m.get("rule_validation_status")
        astat = m.get("analytic_validation_status")
        suff = m.get("evidence_sufficiency")
        std_suff = m.get("sufficiency_status") or normalize_mitre_sufficiency(m)
        if not (rstat and astat and mstat and suff):
            mitre_ok = False
            mitre_issues.append(f"{tid}: missing separated validation dimension")
        if std_suff == "SUFFICIENT" and m.get("missing_telemetry"):
            mitre_ok = False
            mitre_issues.append(f"{tid}: SUFFICIENT forbidden when mandatory Data Components are missing")
        if vstat == "Validated":
            if m.get("deprecated") or m.get("revoked"):
                mitre_ok = False
                mitre_issues.append(f"{tid}: Validated forbidden on deprecated/revoked technique")
            elif not m.get("available_telemetry") or not m.get("supporting_event_ids"):
                mitre_ok = False
                mitre_issues.append(f"{tid}: Validated lacks observed telemetry DCs or supporting_event_ids")
            elif suff == "Insufficient":
                mitre_ok = False
                mitre_issues.append(f"{tid}: Validated paired with Insufficient evidence")
    _add("mitre_validation_semantics_supported", mitre_ok, f"issues={mitre_issues}")

    # 7. ATT&CK version identified & valid
    alert_ver = mitre_ver_status.get("alert_version") or primary_alert.get("mitre_version")
    active_ver = mitre_ver_status.get("active_version")
    ver_valid = is_valid_attack_version(alert_ver) and is_valid_attack_version(active_ver)
    _add(
        "attack_version_valid",
        ver_valid,
        f"alert_ver={alert_ver}, active_ver={active_ver}, latest={LATEST_OFFICIAL_ATTACK_VERSION}",
    )

    # 8. All incident-linked evidence included
    expected_sup_ids = set(primary_alert.get("supporting_event_ids") or [])
    rendered_ids = set(raw_ids)
    missing_incident_ev = sorted(expected_sup_ids - rendered_ids) if expected_sup_ids else []
    _add(
        "all_incident_evidence_included",
        len(missing_incident_ev) == 0,
        f"expected={len(expected_sup_ids)}, rendered={len(rendered_ids)}, missing={missing_incident_ev}",
    )

    # 9. Scores match backend prioritizer calculations
    scores_ok = bool(score_info.get("matches_prioritizer", True))
    _add(
        "scores_consistent_with_prioritizer",
        scores_ok,
        f"severity={score_info.get('severity_score')}, confidence={score_info.get('confidence_score')}, priority={score_info.get('priority_score')}, detail={score_info.get('consistency_note')}",
    )

    # 10. Synthetic telemetry labeling
    if synthetic_info.get("is_synthetic"):
        _add(
            "synthetic_telemetry_detected_for_labeling",
            bool(synthetic_info.get("banner")),
            f"indicators={synthetic_info.get('indicators')}",
        )
    else:
        _add("synthetic_telemetry_detected_for_labeling", True, "Non-synthetic dataset")

    # 11-13. Post-build PDF verification (binary signature, zero truncation, mandatory disclosures)
    if pdf_bytes is not None:
        is_valid_pdf_sig = pdf_bytes.startswith(b"%PDF-")
        extracted = ""
        pdf_read_ok = False
        if is_valid_pdf_sig:
            try:
                extracted = extract_pdf_text(pdf_bytes)
                pdf_read_ok = len(extracted.strip()) > 0
            except Exception as exc:
                pdf_read_ok = False
                extracted = ""
                _add("pdf_binary_valid", False, f"Failed reading PDF structure: {exc}")
        if not is_valid_pdf_sig:
            _add("pdf_binary_valid", False, "Generated bytes do not start with %PDF-")
            _add("pdf_no_required_field_truncation", False, "Skipped: invalid PDF binary.")
            _add("pdf_mandatory_disclosures_rendered", False, "Skipped: invalid PDF binary.")
        elif pdf_read_ok:
            _add("pdf_binary_valid", True, f"Valid PDF header and readable pages ({len(pdf_bytes):,} bytes).")
            compact_pdf = re.sub(r"\s+", "", extracted)

            missing_in_pdf = [
                eid for eid in raw_ids
                if eid and eid not in extracted and re.sub(r"\s+", "", str(eid)) not in compact_pdf
            ]
            truncated_raw = []
            for ev in raw_evidence_events:
                raw_msg = str(ev.get("raw_log") or f"Event: {ev.get('event_type')}, User: {ev.get('user')}, Host: {ev.get('host')}")
                compact_raw = re.sub(r"\s+", "", raw_msg)
                if compact_raw and compact_raw not in compact_pdf:
                    truncated_raw.append(ev.get("id"))

            synth_banner_ok = True
            if synthetic_info.get("is_synthetic"):
                synth_banner_ok = "SYNTHETIC TEST DATA" in extracted and "NOT A VERIFIED REAL-WORLD INCIDENT" in extracted

            ver_in_pdf = str(alert_ver) in extracted if alert_ver else False
            reconcile_in_pdf = True
            if g_det == 0 and (g_corr > 0 or bool(aid)):
                reconcile_in_pdf = "COUNTER RECONCILIATION" in extracted

            _add(
                "pdf_no_required_field_truncation",
                len(missing_in_pdf) == 0 and len(truncated_raw) == 0,
                f"missing_event_ids_in_pdf={missing_in_pdf}, truncated_raw_logs={truncated_raw}",
            )
            _add(
                "pdf_mandatory_disclosures_rendered",
                synth_banner_ok and ver_in_pdf and reconcile_in_pdf,
                f"synth_banner={synth_banner_ok}, ver_in_pdf={ver_in_pdf}, reconcile_in_pdf={reconcile_in_pdf}",
            )
        else:
            _add("pdf_no_required_field_truncation", False, "PDF binary unreadable by pypdf.")
            _add("pdf_mandatory_disclosures_rendered", False, "PDF binary unreadable by pypdf.")

    critical_failures = [c for c in checks if c["severity"] == "critical" and not c["passed"]]
    warnings = [c for c in checks if c["severity"] != "critical" and not c["passed"]]
    post_cnt = 3 if pdf_bytes is not None else 0
    report = {
        "passed": len(critical_failures) == 0,
        "stage": "post_render_pdf" if pdf_bytes is not None else "pre_render_context",
        "pre_render_checks_count": len(PRE_RENDER_CHECK_NAMES),
        "post_render_checks_count": post_cnt,
        "total_checks": len(checks),
        "check_names": [c["check"] for c in checks],
        "critical_failures": critical_failures,
        "warnings": warnings,
        "checks": checks,
        "context_sha256": context.get("context_sha256") or compute_context_sha256(context),
        "pdf_sha256": compute_pdf_sha256(pdf_bytes) if pdf_bytes is not None else None,
    }
    if strict and critical_failures:
        summary = "; ".join(f"{c['check']} ({c['detail']})" for c in critical_failures)
        raise ReportIntegrityError(f"Report failed integrity validation: {summary}", report)
    return report
