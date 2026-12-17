#!/usr/bin/env python3
"""Offline post-remediation configuration dry-run verifier (synthetic snapshots only).

Evaluates a synthetic JSON configuration snapshot against proposed controls C1-C6
from verification.md and NT205 Group 12 report §5.2 (pp. 67-69).

This script runs strictly offline against synthetic JSON files and does NOT
connect to any live infrastructure or claim that the original lab was retested.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

FIXED_MASTERSTUDY_VERSION = (2, 7, 6)
REQUIRED_SIEM_RULES = ("R1", "R2", "R3", "R4", "R5")


@dataclass(frozen=True)
class ControlCheck:
    control_id: str
    title: str
    layer: str
    report_ref: str
    passed: bool
    detail: str


def parse_semver(version_str: str) -> tuple[int, ...]:
    parts = [p.strip() for p in version_str.split(".") if p.strip()]
    if not parts or not all(p.isdigit() for p in parts):
        raise ValueError(f"Unsupported version string: {version_str!r}")
    return tuple(int(p) for p in parts)


def evaluate_config(cfg: dict[str, Any]) -> list[ControlCheck]:
    wp = cfg.get("wordpress", {})
    host = cfg.get("web_host", {})
    net = cfg.get("network_and_endpoints", {})
    ad = cfg.get("active_directory", {})
    mon = cfg.get("monitoring", {})

    # C1 — Plugin Inventory & Patching (CVE-2022-0441 fixed in MasterStudy LMS >= 2.7.6)
    installed = bool(wp.get("masterstudy_lms_installed", True))
    if not installed:
        c1_pass = True
        c1_detail = "MasterStudy LMS plugin is removed."
    else:
        ver_str = str(wp.get("masterstudy_lms_version", "0.0.0"))
        ver_tuple = parse_semver(ver_str)
        c1_pass = ver_tuple >= FIXED_MASTERSTUDY_VERSION
        c1_detail = (
            f"MasterStudy LMS version {ver_str} meets fixed baseline (>= 2.7.6)."
            if c1_pass
            else f"MasterStudy LMS version {ver_str} is below fixed release 2.7.6 (CVE-2022-0441)."
        )

    # C2 — WordPress Roles & DISALLOW_FILE_EDIT
    disallow_edit = bool(wp.get("disallow_file_edit", False))
    unapproved_admins = int(wp.get("unapproved_admin_accounts", 1))
    c2_pass = disallow_edit and unapproved_admins == 0
    c2_detail = (
        "DISALLOW_FILE_EDIT=true and 0 unapproved WordPress Administrator accounts."
        if c2_pass
        else f"disallow_file_edit={disallow_edit}, unapproved_admin_accounts={unapproved_admins}."
    )

    # C3 — Web Server Least Privilege
    runs_as_admin = bool(host.get("service_runs_as_admin", True))
    spawn_restricted = bool(host.get("script_interpreter_spawn_restricted", False))
    c3_pass = (not runs_as_admin) and spawn_restricted
    c3_detail = (
        "Web service runs non-privileged with script-interpreter spawning restricted."
        if c3_pass
        else f"service_runs_as_admin={runs_as_admin}, script_interpreter_spawn_restricted={spawn_restricted}."
    )

    # C4 — DMZ-to-LAN Segmentation & Legacy Script Host Restriction
    dmz_blocked = bool(net.get("dmz_to_lan_admin_ports_blocked", False))
    script_blocked = bool(net.get("mshta_wscript_restricted_for_standard_users", False))
    c4_pass = dmz_blocked and script_blocked
    c4_detail = (
        "DMZ->LAN admin ports blocked and mshta/wscript restricted for standard users."
        if c4_pass
        else f"dmz_to_lan_admin_ports_blocked={dmz_blocked}, mshta_wscript_restricted={script_blocked}."
    )

    # C5 — Active Directory Privilege Hygiene
    laps = bool(ad.get("laps_enabled", False))
    routine_da = int(ad.get("routine_users_in_domain_admins", 1))
    admin_origin_only = bool(ad.get("privileged_sign_in_restricted_to_admin_station", False))
    c5_pass = laps and routine_da == 0 and admin_origin_only
    c5_detail = (
        "LAPS enabled, 0 routine users in Domain Admins, admin sign-ins restricted to admin_station."
        if c5_pass
        else (
            f"laps_enabled={laps}, routine_users_in_domain_admins={routine_da}, "
            f"privileged_sign_in_restricted={admin_origin_only}."
        )
    )

    # C6 — SIEM Detection Coverage
    enabled_rules = {str(r).upper() for r in mon.get("siem_rules_enabled", [])}
    missing_rules = [r for r in REQUIRED_SIEM_RULES if r not in enabled_rules]
    c6_pass = len(missing_rules) == 0
    c6_detail = (
        f"All required defensive detection rules enabled ({', '.join(REQUIRED_SIEM_RULES)})."
        if c6_pass
        else f"Missing required detection rules: {', '.join(missing_rules)}."
    )

    return [
        ControlCheck("C1", "Plugin Inventory & Patching", "WordPress", "§5.2.1, p. 67", c1_pass, c1_detail),
        ControlCheck("C2", "WordPress Roles & File Edit Lock", "WordPress", "§5.2.1, p. 67", c2_pass, c2_detail),
        ControlCheck("C3", "Web Service Least Privilege", "Web Server Host", "§5.2.1, p. 67", c3_pass, c3_detail),
        ControlCheck("C4", "DMZ Segmentation & Script Policy", "Network & Endpoints", "§5.2.2-5.2.3, pp. 68-69", c4_pass, c4_detail),
        ControlCheck("C5", "Active Directory Privilege Hygiene", "Active Directory", "§5.2.3, p. 68", c5_pass, c5_detail),
        ControlCheck("C6", "Detection & Alerting Validation", "SIEM / Monitoring", "§5.2.3, p. 69", c6_pass, c6_detail),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run offline dry-run post-remediation checks on a synthetic config snapshot."
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("poc/data/baseline_lab_config.json"),
        help="Path to synthetic configuration JSON file.",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    args = parser.parse_args(argv)

    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    checks = evaluate_config(cfg)
    passed_count = sum(1 for c in checks if c.passed)

    summary = {
        "mode": "offline_synthetic_dry_run",
        "live_lab_retest": False,
        "config_file": str(args.config),
        "profile": cfg.get("metadata", {}).get("profile", "unknown"),
        "passed": passed_count,
        "total": len(checks),
        "checks": [asdict(c) for c in checks],
    }

    if args.as_json:
        print(json.dumps(summary, indent=2))
    else:
        print("=== NT205 Offline Post-Remediation Dry-Run Verifier ===")
        print(f"Config file : {summary['config_file']} (profile={summary['profile']})")
        print(f"Disclaimer  : Synthetic dry-run only (live_lab_retest={summary['live_lab_retest']})")
        print(f"Score       : {passed_count}/{len(checks)} proposed controls passed")
        print("-" * 72)
        for c in checks:
            tag = "PASS" if c.passed else "FAIL"
            print(f"[{tag}] {c.control_id} | {c.layer} | {c.title} ({c.report_ref})")
            print(f"       {c.detail}")

    return 0 if passed_count == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
