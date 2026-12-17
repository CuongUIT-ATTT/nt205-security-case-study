# Offline Defensive Detection & Verification PoC

This folder contains a **100% offline, zero-dependency Python 3** defensive prototype built on **synthetic fixtures only**. It illustrates how the three security layers documented in the NT205 Group 12 case study—**WordPress**, **Web Server Host**, and **Active Directory**—can be monitored and audited without touching live systems or publishing offensive code.

> **Important Boundaries**
> - All JSONL event streams and JSON configuration snapshots in [`data/`](data/) are **synthetic**.
> - Running these scripts validates **proposed detection logic and offline control checks**—it does **not** reproduce the lab attack and does **not** claim that the original lab was remediated or retested.

---

## Components

| Path | Purpose |
| --- | --- |
| [`detect.py`](detect.py) | Multi-layer detection engine (`R1`–`R5`) with layer separation reporting and optional `--json` output. |
| [`verify_controls.py`](verify_controls.py) | Offline dry-run configuration verifier aligned to controls `C1`–`C6` in [`verification.md`](../verification.md). |
| [`rules/detection_rules.yml`](rules/detection_rules.yml) | Human-readable Sigma-style rule specifications mapped to MITRE ATT&CK (`AD8`, `§§5.1–5.2`). |
| [`data/synthetic_incident.jsonl`](data/synthetic_incident.jsonl) | 10 synthetic events mixing benign controls and 5 multi-layer anomalies (`R1`–`R5`). |
| [`data/synthetic_control.jsonl`](data/synthetic_control.jsonl) | 8 benign synthetic control events expected to produce **0 alerts**. |
| [`data/baseline_lab_config.json`](data/baseline_lab_config.json) | Synthetic pre-hardening configuration snapshot (expected: `0/6` checks pass). |
| [`data/hardened_target_config.json`](data/hardened_target_config.json) | Synthetic target hardened configuration snapshot (expected: `6/6` checks pass). |
| [`../tests/test_poc.py`](../tests/test_poc.py) | Automated `unittest` suite verifying true positives, zero false positives, layer isolation, and control verification. |

---

## Quick Start

```bash
# Detect alerts across synthetic 3-layer incident stream
python poc/detect.py --input poc/data/synthetic_incident.jsonl

# Confirm zero false positives on synthetic benign control stream
python poc/detect.py --input poc/data/synthetic_control.jsonl

# Export structured JSON alert report
python poc/detect.py --input poc/data/synthetic_incident.jsonl --json

# Compare offline synthetic baseline vs. hardened target configuration
python poc/verify_controls.py --config poc/data/baseline_lab_config.json
python poc/verify_controls.py --config poc/data/hardened_target_config.json

# Run full automated test suite
python -m unittest discover -s tests -v
```

---

[Overview](../README.md) · [Attack-Chain Analysis](../ATTACK-FLOW.md) · [Evidence Guide](../evidence.md) · [Proposed Verification](../verification.md)
