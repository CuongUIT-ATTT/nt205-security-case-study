#!/usr/bin/env python3
"""Offline multi-layer defensive detection prototype (synthetic telemetry only).

Evaluates synthetic JSONL events across three separated security boundaries
aligned with the NT205 Group 12 case study:
  1. WordPress Application (R1: unapproved admin role grant; R2: dashboard file edit)
  2. Web Server Host       (R3: web worker spawning script interpreter — separate from CVE-2022-0441)
  3. Active Directory      (R4: privileged sign-in from unapproved zone; R5: DC snapshot / Kerberos anomaly)

This script performs offline file analysis only and never connects to live systems.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

APPROVED_ADMIN_ZONES = frozenset({"admin_station"})
WEB_PARENT_PROCESSES = frozenset({"httpd.exe", "php-cgi.exe", "w3wp.exe", "apache2"})
SUSPICIOUS_CHILD_PROCESSES = frozenset({"powershell.exe", "cmd.exe", "wscript.exe", "mshta.exe"})
MAX_POLICY_TICKET_HOURS = 10


@dataclass(frozen=True)
class Alert:
    rule_id: str
    title: str
    layer: str
    severity: str
    mitre_technique: str
    event_id: str
    timestamp_utc: str
    summary: str
    boundary_note: str
    first_triage_step: str


def evaluate_event(event: dict[str, Any]) -> list[Alert]:
    """Evaluate a single synthetic telemetry event against defensive rules R1-R5."""
    alerts: list[Alert] = []
    event_id = str(event.get("event_id", "UNKNOWN"))
    timestamp = str(event.get("timestamp_utc", ""))
    outcome = str(event.get("outcome", "")).lower()

    if outcome != "success":
        return alerts

    source = str(event.get("source", "")).lower()
    event_type = str(event.get("event_type", "")).lower()

    # R1 — Layer 1 (WordPress): Unapproved Administrator role creation/elevation
    if (
        source == "wordpress_audit"
        and event_type == "role_change"
        and str(event.get("new_role", "")).lower() == "administrator"
        and str(event.get("previous_role", "")).lower() != "administrator"
        and str(event.get("approval_status", "")).lower() != "approved"
    ):
        alerts.append(
            Alert(
                rule_id="R1",
                title="Unapproved WordPress Administrator Role Assignment",
                layer="1. WordPress Application",
                severity="HIGH",
                mitre_technique="T1190 (Initial Access)",
                event_id=event_id,
                timestamp_utc=timestamp,
                summary=(
                    f"Subject '{event.get('subject')}' granted Administrator role "
                    f"(actor={event.get('actor')}, approval={event.get('approval_status')}, "
                    f"origin={event.get('source_zone')})."
                ),
                boundary_note=(
                    "Application-layer role exposure only; does not independently "
                    "prove operating-system code execution."
                ),
                first_triage_step=(
                    "Disable unauthorized WP admin account, inspect plugin versions "
                    "(MasterStudy LMS >= 2.7.6), and review authentication logs."
                ),
            )
        )

    # R2 — Layer 1 (WordPress Hardening): Dashboard theme/plugin file edit in production
    if (
        source == "wordpress_audit"
        and event_type == "theme_file_edit"
        and bool(event.get("disallow_file_edit_expected", True))
    ):
        alerts.append(
            Alert(
                rule_id="R2",
                title="WordPress Dashboard Theme/Plugin File Modification",
                layer="1. WordPress Application",
                severity="HIGH",
                mitre_technique="T1059 (Execution Preparation)",
                event_id=event_id,
                timestamp_utc=timestamp,
                summary=(
                    f"Actor '{event.get('actor')}' modified '{event.get('target_file')}' "
                    f"via dashboard while DISALLOW_FILE_EDIT should be enforced."
                ),
                boundary_note=(
                    "Bridges WordPress admin privileges toward host-level execution; "
                    "separate configuration weakness from CVE-2022-0441."
                ),
                first_triage_step=(
                    "Diff modified theme files against clean baseline and enforce "
                    "define('DISALLOW_FILE_EDIT', true) in wp-config.php."
                ),
            )
        )

    # R3 — Layer 2 (Web Server Host): Web worker spawning script interpreter
    if source == "windows_host" and event_type == "process_create":
        parent = str(event.get("parent_process", "")).lower()
        child = str(event.get("child_process", "")).lower()
        if parent in WEB_PARENT_PROCESSES and child in SUSPICIOUS_CHILD_PROCESSES:
            alerts.append(
                Alert(
                    rule_id="R3",
                    title="Web Server Worker Spawning Script Interpreter",
                    layer="2. Web Server Host",
                    severity="CRITICAL",
                    mitre_technique="T1059.001 (PowerShell / Script Execution)",
                    event_id=event_id,
                    timestamp_utc=timestamp,
                    summary=(
                        f"Host role '{event.get('host_role')}' observed '{parent}' -> '{child}' "
                        f"(window_style={event.get('window_style', 'unknown')})."
                    ),
                    boundary_note=(
                        "Independent host-level execution telemetry; evaluated separately "
                        "from WordPress CVE-2022-0441."
                    ),
                    first_triage_step=(
                        "Isolate DMZ web host, review web-service account privileges, "
                        "and capture volatile process/network telemetry."
                    ),
                )
            )

    # R4 — Layer 3 (Active Directory): Privileged directory sign-in from unapproved zone
    if (
        source == "windows_ad"
        and event_type == "directory_sign_in"
        and str(event.get("privilege_tier", "")).lower() == "domain_admin"
        and str(event.get("source_zone", "")).lower() not in APPROVED_ADMIN_ZONES
    ):
        alerts.append(
            Alert(
                rule_id="R4",
                title="Privileged Directory Sign-In from Unapproved Origin",
                layer="3. Active Directory",
                severity="CRITICAL",
                mitre_technique="T1550.002 (Use Alternate Authentication Material)",
                event_id=event_id,
                timestamp_utc=timestamp,
                summary=(
                    f"Privileged subject '{event.get('subject')}' authenticated to "
                    f"'{event.get('host_role')}' from unapproved zone '{event.get('source_zone')}' "
                    f"using {event.get('auth_package', 'unknown')}."
                ),
                boundary_note=(
                    "Indicates lateral movement toward core identity infrastructure "
                    "outside approved admin workstations."
                ),
                first_triage_step=(
                    "Verify source workstation integrity, inspect Event ID 4624/4672 "
                    "logon context, and validate AD tiering & LAPS controls."
                ),
            )
        )

    # R5 — Layer 3 (Domain Controller): Directory snapshot or Kerberos ticket anomaly
    if source == "windows_ad" and str(event.get("host_role", "")).lower() == "domain_controller":
        if event_type == "volume_shadow_create" and not bool(event.get("change_ticket_present", False)):
            alerts.append(
                Alert(
                    rule_id="R5",
                    title="Unauthorized Volume Shadow Copy on Domain Controller",
                    layer="3. Active Directory",
                    severity="CRITICAL",
                    mitre_technique="T1003.003 (OS Credential Dumping: NTDS)",
                    event_id=event_id,
                    timestamp_utc=timestamp,
                    summary="Volume Shadow Copy created on Domain Controller without an approved change ticket.",
                    boundary_note="Signals potential offline directory database (ntds.dit) extraction risk.",
                    first_triage_step="Quarantine affected session, audit DC administrative activity, and initiate AD incident response.",
                )
            )

        if event_type == "kerberos_tgs_request":
            lifetime_hours = int(event.get("ticket_lifetime_hours", 0))
            enc_type = str(event.get("encryption_type", "")).upper()
            if lifetime_hours > MAX_POLICY_TICKET_HOURS or enc_type == "RC4":
                alerts.append(
                    Alert(
                        rule_id="R5",
                        title="Anomalous Kerberos Service Ticket (Event ID 4769)",
                        layer="3. Active Directory",
                        severity="CRITICAL",
                        mitre_technique="T1558.001 (Golden Ticket Indicator)",
                        event_id=event_id,
                        timestamp_utc=timestamp,
                        summary=(
                            f"Event 4769 for '{event.get('subject')}' showed lifetime={lifetime_hours}h "
                            f"(policy max {MAX_POLICY_TICKET_HOURS}h) and encryption={enc_type}."
                        ),
                        boundary_note=(
                            "Matches forged-ticket anomalies discussed in report §5.2.3 (p. 69); "
                            "indicates domain-wide persistence risk."
                        ),
                        first_triage_step=(
                            "Validate KDC policy, inspect suspicious TGT/TGS lineage, and plan "
                            "coordinated double krbtgt password rotation if compromise is confirmed."
                        ),
                    )
                )

    return alerts


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {line_no} of {path}: {exc}") from exc
    return events


def evaluate_events(events: Iterable[dict[str, Any]]) -> list[Alert]:
    results: list[Alert] = []
    for event in events:
        results.extend(evaluate_event(event))
    return results


def build_report(input_path: Path, events: list[dict[str, Any]], alerts: list[Alert]) -> dict[str, Any]:
    layers_triggered = sorted({a.layer for a in alerts})
    return {
        "mode": "offline_synthetic_detection",
        "input_file": str(input_path),
        "events_evaluated": len(events),
        "alerts_triggered": len(alerts),
        "layers_with_alerts": layers_triggered,
        "boundary_summary": {
            "wordpress_layer_alerted": any(a.layer.startswith("1.") for a in alerts),
            "web_host_layer_alerted": any(a.layer.startswith("2.") for a in alerts),
            "active_directory_layer_alerted": any(a.layer.startswith("3.") for a in alerts),
        },
        "alerts": [asdict(a) for a in alerts],
    }


def print_human_report(report: dict[str, Any]) -> None:
    print("=== NT205 Offline Synthetic Detection PoC ===")
    print(f"Input file       : {report['input_file']}")
    print(f"Events evaluated : {report['events_evaluated']}")
    print(f"Alerts triggered : {report['alerts_triggered']}")
    b = report["boundary_summary"]
    print(
        "Layer boundaries : "
        f"WordPress={b['wordpress_layer_alerted']} | "
        f"WebHost={b['web_host_layer_alerted']} | "
        f"ActiveDirectory={b['active_directory_layer_alerted']}"
    )
    print("-" * 72)
    if not report["alerts"]:
        print("Result: 0 alerts triggered (clean / control baseline).")
        return

    for idx, alert in enumerate(report["alerts"], 1):
        print(
            f"[{idx}] {alert['rule_id']} | {alert['severity']} | {alert['layer']} | "
            f"{alert['event_id']} @ {alert['timestamp_utc']}"
        )
        print(f"    Title    : {alert['title']}")
        print(f"    MITRE    : {alert['mitre_technique']}")
        print(f"    Observed : {alert['summary']}")
        print(f"    Boundary : {alert['boundary_note']}")
        print(f"    Triage   : {alert['first_triage_step']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run NT205 offline defensive detection rules against synthetic JSONL logs."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=Path("poc/data/synthetic_incident.jsonl"),
        help="Path to synthetic JSONL telemetry file.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output structured JSON report instead of human-readable text.",
    )
    parser.add_argument(
        "--fail-on-alert",
        action="store_true",
        help="Exit with code 2 if one or more alerts are triggered.",
    )
    args = parser.parse_args(argv)

    events = load_jsonl(args.input)
    alerts = evaluate_events(events)
    report = build_report(args.input, events, alerts)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print_human_report(report)

    if args.fail_on_alert and alerts:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
