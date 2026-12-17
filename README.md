# NT205 — Enterprise WordPress & Active Directory Security Case Study

**Author:** Pham Hung Cuong · **Course Project:** NT205 Network Security (Group 12) · **Scope:** Authorized Isolated University Lab

This repository documents an end-to-end enterprise security assessment performed in an isolated virtual lab, separating **observed lab outcomes**, **personal contributions (`AD1`, `AD4`, `AD5`, `AD6`, `AD8`)**, **high-level attack-chain analysis**, and a **runnable offline defensive PoC** using synthetic telemetry.

> **Disclosure & Scope Notice:** To keep the writeup safe and portfolio-ready, this repository contains **no** exploit code, payloads, reproduction commands, live credentials, lab IP addresses, unredacted captures, or teammate personal data. All executable scripts under [`poc/`](poc/README.md) run strictly offline against synthetic fixtures.

---

## 1. Three Distinct Lab Outcomes

A central goal of this case study is keeping each security boundary distinct rather than conflating an application vulnerability with full infrastructure compromise:

| Layer | Observed Lab Outcome | Boundary & Evidence Scope |
| --- | --- | --- |
| **1. WordPress Application** | Testing `CVE-2022-0441` (broken access control in MasterStudy LMS prior to `2.7.6`) resulted in an unauthorized WordPress `Administrator` account. | **Application role only** (`§4.2.1`, PDF pp. 41–43). `CVE-2022-0441` alone does **not** grant operating system code execution. |
| **2. Web Server Host** | A separate host-level check confirmed remote command execution on the lab web server after leveraging WordPress dashboard file editing. | **Separate host-level step** (`§4.2.2–4.2.3`, PDF pp. 43–48). *Evidence caveat:* the narrative on p. 47 claims `SYSTEM`, whereas the active session output on p. 48 shows a named user token; exact web-host privilege therefore remains unverified. |
| **3. Active Directory** | Following internal traversal from the web zone to a domain-joined workstation and privileged credential reuse, the group confirmed a `SYSTEM` session on the lab Domain Controller. | **Internal directory impact** (`§§4.3–4.4`, PDF pp. 48–59). The report establishes Domain Controller access in the lab without claiming an affected-host count. |

---

## 2. Sanitized Lab Architecture & Trust Boundaries

The lab used host-based firewall rules on a shared virtual network to separate an externally reachable DMZ web host from internal enterprise assets (`§3.1`, PDF p. 30; `§3.3.2`, PDF pp. 35–36). Network addresses, host identifiers, and tunnel endpoints are intentionally omitted.

```mermaid
flowchart LR
    subgraph EXT["External Zone (Simulated Internet)"]
        A["Assessment Node"]
    end

    subgraph DMZ["DMZ — Web Zone"]
        W["Web Server Host<br/>(WordPress + MasterStudy LMS)"]
    end

    subgraph INT["Internal Zone — Corporate LAN"]
        WS["Domain-Joined<br/>Employee Workstation"]
        DC["Active Directory<br/>Domain Controller"]
        SVC["Internal Services<br/>(File / Mail)"]
    end

    A -- "1. Public HTTP exposure<br/>(CVE-2022-0441 -> WP Admin)" --> W
    W -. "Host Firewall: Direct<br/>DMZ -> LAN Blocked" .-> INT
    WS -- "2. User-initiated internal<br/>access & relay path" --> W
    WS -- "3. Privileged credential reuse<br/>(Internal lateral movement)" --> DC
    DC --- SVC
```

---

## 3. High-Level Lab Attack Chain (Conceptual Overview)

For the full phase-by-phase breakdown—including trust boundaries crossed, root-cause weaknesses, and MITRE ATT&CK defensive mappings—read **[`ATTACK-FLOW.md`](ATTACK-FLOW.md)**.

```mermaid
flowchart TB
    P1["Phase 1: Application Access Control<br/>Outdated MasterStudy LMS (CVE-2022-0441)<br/>-> Unauthorized WordPress Admin (§4.2.1, pp. 41-43)"]
    P2["Phase 2: Separate Web Host Execution<br/>Dashboard file editing enabled + weak host isolation<br/>-> Active web-host session (§4.2.2-4.2.3, pp. 43-48)"]
    P3["Phase 3: Crossing the DMZ Boundary<br/>Direct DMZ->LAN blocked; deceptive update prompt<br/>-> Internal workstation session (§4.3, pp. 48-56)"]
    P4["Phase 4: Active Directory Impact & Persistence Risk<br/>Cached admin credential reuse -> DC session (§4.4, pp. 56-59)<br/>Directory database & Kerberos ticket risk (§4.5, pp. 60-63)"]

    P1 --> P2 --> P3 --> P4
```

---

## 4. Personal Contribution (`AD1`, `AD4`, `AD5`, `AD6`, `AD8`)

| Task ID | Confirmed Scope of Contribution | Original Report Reference |
| --- | --- | --- |
| **AD1** | Helped define lab scope and web-vs-internal trust boundaries. | `§3.1`, p. 30; `§4.1`, p. 41 |
| **AD4** | Tested WordPress administrator exposure (`CVE-2022-0441`) and evaluated web-host execution separately. | `§4.2`, pp. 41–48 |
| **AD5** | Conducted the internal lateral movement assessment across the DMZ/LAN boundary. | `§4.3`, pp. 48–56 |
| **AD6** | Verified that lab access extended to the Active Directory Domain Controller. | `§4.4`, pp. 56–59 |
| **AD8** | Mapped observed lab behaviors to MITRE ATT&CK and proposed layered mitigations. | `§§5.1–5.2`, pp. 64–69 |

See **[`evidence.md`](evidence.md)** for full verification pointers and evidence boundaries.

---

## 5. Runnable Offline Defensive PoC (Synthetic Data Only)

To demonstrate how the three layers above can be detected and audited without touching live systems, [`poc/`](poc/README.md) provides a zero-dependency Python 3 defensive prototype:

```bash
# 1. Run multi-layer detection on synthetic attack telemetry (expect 5 alerts across 3 layers)
python poc/detect.py --input poc/data/synthetic_incident.jsonl

# 2. Run the same engine on benign control telemetry (expect 0 false positives)
python poc/detect.py --input poc/data/synthetic_control.jsonl

# 3. Run offline dry-run post-remediation verification on synthetic config snapshots
python poc/verify_controls.py --config poc/data/baseline_lab_config.json
python poc/verify_controls.py --config poc/data/hardened_target_config.json

# 4. Run automated unit & regression tests (TP, TN, layer isolation, control checks)
python -m unittest discover -s tests -v
```

---

## 6. Repository Guide

- **[`ATTACK-FLOW.md`](ATTACK-FLOW.md)** — Conceptual 4-phase lab attack-chain narrative & MITRE ATT&CK defensive matrix (`AD8`).
- **[`evidence.md`](evidence.md)** — Verified findings table, personal contributions (`AD1`, `AD4`, `AD5`, `AD6`, `AD8`), and report page index.
- **[`verification.md`](verification.md)** — Proposed post-remediation verification checklist (**unverified** — no live retest claimed).
- **[`poc/README.md`](poc/README.md)** — Offline synthetic detection engine (`poc/detect.py`), Sigma-style rules (`poc/rules/detection_rules.yml`), and control dry-run verifier (`poc/verify_controls.py`).
