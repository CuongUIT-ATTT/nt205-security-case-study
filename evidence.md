# Evidence Guide & Personal Contributions

Page references below use the PDF page counter of the **NT205 Group 12 final report** (matching printed page numbers `2–71`). The original report PDF and raw lab screenshots remain private and are **not** included in this repository. Reviewers with authorized access to the course submission can verify each claim against the exact sections listed below.

---

## 1. Observed Lab Findings (Group 12 Report)

Each security layer is tracked independently so application flaws are never conflated with host or directory compromise:

| Layer / Finding | Report Section & PDF Pages | What the Authorized Report Establishes | Verification Scope & Caveats |
| --- | --- | --- | --- |
| **WordPress Administrator Access** | `§4.2.1`, pp. 41–43 | Testing `CVE-2022-0441` against MasterStudy LMS v2.7.5 produced a WordPress `Administrator` account (`p. 43`). | Establishes **application-level role exposure only**. Does not independently confirm OS execution. |
| **Web Server Host Execution** | `§4.2.2–4.2.3`, pp. 43–48 | Separate post-admin file modification produced an active execution session on the lab web host (`p. 48`). | Separate from `CVE-2022-0441`. Narrative on `p. 47` claims `SYSTEM`, while the captured session token on `p. 48` displays a named user account; exact web-host privilege therefore remains **unresolved**. |
| **Internal Traversal (DMZ -> LAN)** | `§4.3`, pp. 48–56 | Direct DMZ-to-LAN administrative access was blocked by host firewall rules (`§3.3.2`, pp. 35–36; `§4.3.2`, p. 50). A user-driven update prompt established a session on the internal Windows workstation (`p. 56`). | Demonstrates how unrestricted legacy script execution on endpoints undermines one-way DMZ filtering. |
| **Active Directory / DC Impact** | `§4.4`, pp. 56–59 *(plus persistence risk in `§4.5`, pp. 60–63)* | Cached domain administrative credentials on the workstation led to remote execution and a live `NT AUTHORITY\SYSTEM` session on the lab Domain Controller (`§4.4.2`, p. 59). | Establishes Domain Controller compromise in the lab without claiming a total count of compromised hosts. |

---

## 2. Confirmed Personal Contributions (`AD1`, `AD4`, `AD5`, `AD6`, `AD8`)

Only the five task identifiers explicitly confirmed for **Pham Hung Cuong** are listed below. Report citations indicate the Group 12 sections supported by each task; they reflect collaborative team deliverables rather than sole authorship of the entire report.

| Task ID | Confirmed Individual Contribution | Supporting Report Reference |
| --- | --- | --- |
| **AD1** | Helped define lab assessment scope and identify trust boundaries between the external, DMZ web, and internal Active Directory zones. | `§3.1`, p. 30; `§4.1`, p. 41 |
| **AD4** | Tested WordPress access control (`CVE-2022-0441`) and separately validated host-level execution behavior on the lab web server. | `§4.2`, pp. 41–48 |
| **AD5** | Performed the internal lateral movement assessment across the DMZ-to-workstation boundary inside the isolated lab. | `§4.3`, pp. 48–56 |
| **AD6** | Verified that post-exploitation access extended to the lab Active Directory Domain Controller. | `§4.4`, pp. 56–59 |
| **AD8** | Helped map observed lab behaviors to the MITRE ATT&CK Enterprise matrix and formulated layered defensive mitigations. | `§§5.1–5.2`, pp. 64–69 |

---

## 3. Separation of Observed Facts vs. Proposed Controls

- **Observed in the lab:** Chapters 3–4 (`pp. 30–63`) record the controlled lab topology and observed outcomes, subject to the p. 48 privilege caveat and `§6.2` lab limitations (`pp. 70–71`).
- **Proposed only (unverified):** Chapter 5 (`§5.2`, pp. 67–69), [`verification.md`](verification.md), and the offline detection/configuration scripts in [`poc/`](poc/README.md) represent **proposed defensive checks and synthetic dry-runs**—no post-remediation retest of the original lab is claimed.

---

[Overview](README.md) · [Attack-Chain Analysis](ATTACK-FLOW.md) · [Proposed Verification](verification.md) · [Offline Defensive PoC](poc/README.md)
