"""Automated tests for the NT205 offline defensive PoC (synthetic fixtures only)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "poc"))

import detect  # noqa: E402
import verify_controls  # noqa: E402


class TestOfflineDetectionPoC(unittest.TestCase):
    def test_synthetic_incident_triggers_all_five_rules_across_three_layers(self) -> None:
        events = detect.load_jsonl(REPO_ROOT / "poc" / "data" / "synthetic_incident.jsonl")
        alerts = detect.evaluate_events(events)

        triggered = [(a.rule_id, a.event_id) for a in alerts]
        self.assertEqual(
            triggered,
            [
                ("R1", "SYN-003"),
                ("R2", "SYN-005"),
                ("R3", "SYN-006"),
                ("R4", "SYN-008"),
                ("R5", "SYN-010"),
            ],
        )

        report = detect.build_report(Path("synthetic_incident.jsonl"), events, alerts)
        self.assertTrue(report["boundary_summary"]["wordpress_layer_alerted"])
        self.assertTrue(report["boundary_summary"]["web_host_layer_alerted"])
        self.assertTrue(report["boundary_summary"]["active_directory_layer_alerted"])

    def test_synthetic_control_produces_zero_false_positives(self) -> None:
        events = detect.load_jsonl(REPO_ROOT / "poc" / "data" / "synthetic_control.jsonl")
        alerts = detect.evaluate_events(events)
        self.assertEqual(alerts, [])

    def test_wordpress_admin_alert_does_not_claim_web_host_execution(self) -> None:
        """CVE-2022-0441 (WP Admin role) must stay isolated from Web Host execution (R3)."""
        wp_only_event = {
            "event_id": "ISO-001",
            "timestamp_utc": "2026-05-14T09:02:15Z",
            "source": "wordpress_audit",
            "host_role": "dmz_web",
            "event_type": "role_change",
            "actor": "unauthenticated_request",
            "subject": "demo_new_admin",
            "previous_role": "none",
            "new_role": "Administrator",
            "approval_status": "missing",
            "source_zone": "external",
            "outcome": "success",
        }
        alerts = detect.evaluate_events([wp_only_event])
        report = detect.build_report(Path("inline"), [wp_only_event], alerts)

        self.assertEqual([a.rule_id for a in alerts], ["R1"])
        self.assertTrue(report["boundary_summary"]["wordpress_layer_alerted"])
        self.assertFalse(report["boundary_summary"]["web_host_layer_alerted"])
        self.assertFalse(report["boundary_summary"]["active_directory_layer_alerted"])

    def test_dc_unauthorized_shadow_copy_triggers_r5(self) -> None:
        shadow_event = {
            "event_id": "DC-VSS-01",
            "timestamp_utc": "2026-05-14T09:16:00Z",
            "source": "windows_ad",
            "host_role": "domain_controller",
            "event_type": "volume_shadow_create",
            "change_ticket_present": False,
            "outcome": "success",
        }
        alerts = detect.evaluate_events([shadow_event])
        self.assertEqual([a.rule_id for a in alerts], ["R5"])


class TestOfflineControlVerifier(unittest.TestCase):
    def test_baseline_config_fails_all_six_proposed_controls(self) -> None:
        cfg = json.loads((REPO_ROOT / "poc" / "data" / "baseline_lab_config.json").read_text(encoding="utf-8"))
        checks = verify_controls.evaluate_config(cfg)
        self.assertEqual(len(checks), 6)
        self.assertEqual([c.control_id for c in checks if not c.passed], ["C1", "C2", "C3", "C4", "C5", "C6"])

    def test_hardened_target_config_passes_all_six_proposed_controls(self) -> None:
        cfg = json.loads((REPO_ROOT / "poc" / "data" / "hardened_target_config.json").read_text(encoding="utf-8"))
        checks = verify_controls.evaluate_config(cfg)
        self.assertEqual(len(checks), 6)
        self.assertTrue(all(c.passed for c in checks))

    def test_plugin_removed_passes_c1(self) -> None:
        cfg = json.loads((REPO_ROOT / "poc" / "data" / "hardened_target_config.json").read_text(encoding="utf-8"))
        cfg["wordpress"]["masterstudy_lms_installed"] = False
        cfg["wordpress"].pop("masterstudy_lms_version", None)
        checks = {c.control_id: c for c in verify_controls.evaluate_config(cfg)}
        self.assertTrue(checks["C1"].passed)


if __name__ == "__main__":
    unittest.main()
