# Post-Remediation Verification Checklist

**Status: Proposed — Unverified.**  
This checklist translates the defensive recommendations from the NT205 Group 12 report (`§5.2`, PDF pp. 67–69) into concrete verification steps. **No completed post-remediation retest on the original lab is claimed here.**

For each item in a real retest, record the review date, expected state, observed state, and a redacted evidence reference. Keep a check open until objective evidence is collected.

To see an **offline synthetic dry-run** demonstrating how these six controls can be checked programmatically against configuration snapshots, run [`poc/verify_controls.py`](poc/verify_controls.py).

---

## Verification Matrix

| ID | Control Area | Target Layer | Report Basis | Verification Criteria (Proposed) | Status |
| --- | --- | --- | --- | --- | --- |
| **C1** | **Plugin Inventory & Patching** | WordPress | `§5.2.1`, p. 67 | Confirm MasterStudy LMS is removed or upgraded to a fixed release (`>= 2.7.6` addressing `CVE-2022-0441`). Retain package inventory record. | `[ ] Proposed` |
| **C2** | **WordPress Roles & File Edit Lock** | WordPress | `§5.2.1`, p. 67 | Audit all `Administrator` accounts against approved owners; verify standard users cannot self-elevate; confirm `DISALLOW_FILE_EDIT` is `true` in `wp-config.php`. | `[ ] Proposed` |
| **C3** | **Web Service Least Privilege** | Web Server Host | `§5.2.1`, p. 67 | Verify the web server daemon runs under a dedicated non-administrative account unable to elevate via UAC or invoke administrative shells. | `[ ] Proposed` |
| **C4** | **DMZ-to-Internal Segmentation & Endpoint Script Policy** | Network & Endpoints | `§5.2.2–5.2.3`, pp. 68–69 | Confirm disallowed DMZ-to-LAN administrative ports (`445`, `3389`, `5985/5986`) are blocked and logged; verify `mshta.exe` / `wscript.exe` are restricted for standard users (WDAC / AppLocker). | `[ ] Proposed` |
| **C5** | **Active Directory Privilege Hygiene** | Active Directory | `§5.2.3`, p. 68 | Confirm unique per-host local admin credentials (LAPS), routine accounts excluded from Domain Admins, and privileged sign-ins restricted to approved admin workstations. | `[ ] Proposed` |
| **C6** | **Detection & Alerting Validation** | SIEM / Monitoring | `§5.2.3`, p. 69 | Replay **synthetic offline events** (or authorized tabletop simulations) to verify alerts fire for: unapproved WP admin grants, anomalous web child processes, unapproved-origin privileged AD sign-ins, DC shadow-copy creation, and anomalous Kerberos ticket lifetimes (`Event ID 4769`). | `[ ] Proposed` |

---

[Overview](README.md) · [Attack-Chain Analysis](ATTACK-FLOW.md) · [Evidence & Contributions](evidence.md) · [Offline Defensive PoC](poc/README.md)
