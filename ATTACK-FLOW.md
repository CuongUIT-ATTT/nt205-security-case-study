# Lab Attack-Chain Analysis & Defensive Mapping

This document summarizes the **conceptual flow** of the NT205 Group 12 enterprise lab scenario so technical reviewers and hiring managers can understand **how each control weakness compounded into the next layer** and **where defensive controls break the chain**.

> **Analytical Writeup Only:** Specific commands, exploit scripts, binary payloads, host addresses, credentials, and raw report screenshots are intentionally omitted. Section and page references point to the private Group 12 final report (PDF page counter, pp. 1–71).

---

## 1. End-to-End Narrative by Phase

### Phase 1 — Initial Web Application Exposure (`§4.2.1`, PDF pp. 41–43 · `AD4`)
- **Starting condition:** The lab web server in the DMZ hosted a public-facing WordPress site running an unpatched third-party plugin, **MasterStudy LMS v2.7.5** (affected by `CVE-2022-0441`, fixed in `2.7.6`).
- **Root cause:** The registration endpoint trusted client-supplied role parameters without enforcing server-side authorization checks, allowing an unauthenticated caller to provision a new account with the WordPress `Administrator` role.
- **Boundary established:** **Application-layer administrative control only.** Obtaining a WordPress administrator account does not itself prove operating-system execution on the underlying host.

### Phase 2 — Separate Web Server Host Execution (`§4.2.2–4.2.3`, PDF pp. 43–48 · `AD4`)
- **Why this is separate from `CVE-2022-0441`:** Moving from the WordPress dashboard to the operating system required additional misconfigurations and actions outside the plugin vulnerability—specifically, WordPress's built-in file editing feature remained enabled (`DISALLOW_FILE_EDIT` was not enforced), and the web runtime permitted launching OS-level script interpreters.
- **Observed behavior:** Modifying an active theme file allowed the lab test to trigger OS-level execution and establish a managed session from the web server host (`§4.2.3`, pp. 47–48). The scenario also evaluated a local privilege-elevation path bypassing Windows User Account Control (UAC) via auto-elevating system components.
- **Evidence limitation (important):** While the report narrative on p. 47 describes the resulting web-host session as `SYSTEM`, the session output screenshot on p. 48 displays a named user token rather than `NT AUTHORITY\SYSTEM`. This case study therefore documents **confirmed host execution** while marking the exact web-server privilege level as **unverified**.

### Phase 3 — Internal Reconnaissance & Crossing the DMZ Boundary (`§4.3`, PDF pp. 48–56 · `AD5`)
- **Network constraint tested:** The lab web server enforced a host-based outbound firewall rule blocking direct network connections from the DMZ web host into internal LAN addresses (`§3.3.2`, pp. 35–36; `§4.3.2`, p. 50).
- **How the boundary failed in the lab:**
  1. Local credential-memory inspection on the web host was evaluated first (`§4.3.1`, p. 49).
  2. Because direct inbound ports on the internal workstation were unreachable from the DMZ host, the scenario pivoted to **user-driven traversal**: displaying a deceptive internal security-update prompt on the compromised web portal (`§4.3.3`, pp. 51–55).
  3. Because legacy script-host execution (`mshta.exe` / Windows Script Host) was not restricted on the workstation, opening the update prompt initiated an outbound connection from the internal workstation back to a relay listener on the web host, bypassing the one-way DMZ-to-LAN block and establishing an active internal workstation session (`p. 56`).

### Phase 4 — Active Directory Impact & Persistence Risk (`§§4.4–4.5`, PDF pp. 56–63 · `AD6`)
- **Privilege reuse on endpoints (`§4.4.1`, pp. 56–58):** After escalating locally on the domain-joined workstation, memory inspection revealed cached authentication material belonging to a domain administrative account that had previously signed into the workstation.
- **Domain Controller compromise (`§4.4.2`, pp. 58–59):** Because the lab lacked tiering, credential isolation, and per-host local password management, reusing that alternate authentication material over internal Windows administration protocols enabled service execution on the Domain Controller. The session table on `p. 59` confirms an active `NT AUTHORITY\SYSTEM` session on the lab Domain Controller.
- **Domain-wide persistence risk (`§4.5`, pp. 60–63):** The group report further documented how Domain Controller access exposes the Active Directory database (`ntds.dit` via Volume Shadow Copy) and Kerberos service signing keys (`krbtgt`), creating forged-ticket persistence risk that survives ordinary user password resets unless full incident recovery (including double `krbtgt` rotation) is executed.

---

## 2. MITRE ATT&CK Defensive Matrix (`AD8` · `§§5.1–5.2`, PDF pp. 64–69)

The table below aligns the techniques mapped in Chapter 5 of the Group 12 report with **defensive telemetry signals**, **proposed mitigations**, and the **offline synthetic detection rules** implemented in [`poc/detect.py`](poc/detect.py).

| Stage | MITRE Tactic | Technique (Report `§5.1`) | Defensive Telemetry Signal | Proposed Mitigation (Report `§5.2` — Unverified) | Offline Synthetic PoC Rule |
| --- | --- | --- | --- | --- | --- |
| **1. Web Initial Access** | Initial Access (`TA0001`) | Exploit Public-Facing Application (`T1190`) | Unauthenticated or unapproved WordPress `Administrator` creation / role escalation | Patch MasterStudy LMS (`>= 2.7.6`), maintain plugin inventory, deploy WAF rules | `R1` (`poc/detect.py`) |
| **2. Web Host Execution** | Execution (`TA0002`) | Command & Scripting Interpreter: PowerShell (`T1059.001`) | Theme/plugin PHP modification in prod; web worker spawning hidden shell/script interpreter | Set `DISALLOW_FILE_EDIT = true`; run web service with least privilege | `R2`, `R3` (`poc/detect.py`) |
| **2b. Host Elevation** | Privilege Escalation (`TA0004`) | Abuse Elevation Control Mechanism: Bypass UAC (`T1548.002`) | Unexpected `HKCU\...\ms-settings` modification followed by auto-elevating binary launch | Endpoint behavioral detection (EDR), least-privilege service accounts (non-admin) | Covered conceptually in `R3` / `verification.md` |
| **3. Credential Access** | Credential Access (`TA0006`) | OS Credential Dumping: LSASS Memory (`T1003.001`) | Unusual process handle reads against `lsass.exe` or memory-dump utilities on servers | Credential Guard / LSASS PPL, EDR behavioral alerting, restrict debug privileges | Proposed control (`§5.2.3`, p. 69) |
| **3b. User-Driven Traversal** | Initial Access / Execution (`TA0001` / `TA0002`) | Phishing: Spearphishing Link (`T1566.002`) & User Execution: Malicious File (`T1204.002`) | Unexpected `.hta` download from internal web portal; `mshta.exe` spawning script host | Block `mshta.exe` / `wscript.exe` via WDAC or AppLocker (`§5.2.2`, p. 68) | Proposed control (`§5.2.2`, p. 68) |
| **3c. Boundary Relay** | Command & Control (`TA0011`) | Proxy: Internal Proxy (`T1090.002`) | Unexpected listening port on DMZ web host receiving connections from internal LAN | Strict bidirectional DMZ/LAN network segmentation & egress filtering (`§5.2.3`, pp. 68–69) | `C4` (`poc/verify_controls.py`) |
| **4. AD Lateral Movement** | Lateral Movement (`TA0008`) | Use Alternate Authentication Material: Pass the Hash (`T1550.002`) | Privileged network logon (`Event ID 4624` Type 3 + `4672`) from unapproved source zone/host | Deploy Microsoft LAPS, enforce AD tiering, restrict admin logon origins (`§5.2.3`, p. 68) | `R4` (`poc/detect.py`) |
| **4b. Directory Exposure** | Credential Access (`TA0006`) | OS Credential Dumping: NTDS (`T1003.003`) | Unauthorized Volume Shadow Copy creation (`Event ID 4688`) targeting DC system volume | High-priority SIEM alert on DC shadow-copy creation (`§5.2.3`, p. 69) | `R5` (`poc/detect.py`) |
| **4c. Domain Persistence** | Credential Access / Persistence (`TA0006` / `TA0003`) | Steal or Forge Kerberos Tickets: Golden Ticket (`T1558.001`) | `Event ID 4769` with anomalous ticket lifetime (> policy max) or downgraded RC4 encryption | Monitor `4769` anomalies; rotate `krbtgt` twice during incident recovery (`§5.2.3`, p. 69) | `R5` (`poc/detect.py`) |

---

## 3. Lab Limitations Documented in the Report (`§6.2`, PDF pp. 70–71)

To avoid overstating what the lab proved, the Group 12 report explicitly notes three environment constraints:
1. **No enterprise NGFW / DLP / EDR stack** was deployed in the lab, making lateral movement easier than in hardened production environments.
2. **No advanced evasion hardening** was evaluated against modern endpoint security products.
3. **Low background traffic** in the isolated virtual lab meant security events stood out without production noise.

---

[Overview](README.md) · [Evidence & Contributions](evidence.md) · [Proposed Verification](verification.md) · [Offline Defensive PoC](poc/README.md)
