# Evidence guide

Use the PDF page counter in the NT205 Group 12 final report. The original report and screenshots remain private. These references let a reviewer with authorized access check the recorded results. This summary does not independently reproduce them.

## What the group observed

| Finding | Original report | What to verify |
| --- | --- | --- |
| WordPress administrator access | §4.2.1, pp. 41–43 | On p. 43, find the confirmation that the MasterStudy LMS test created an administrator account. This establishes an application role only. |
| Web server code execution | §4.2.3, pp. 47–48 | Compare the narrative with the active session and token field. A named account appears on p. 48, so SYSTEM on the web server remains unverified. CVE-2022-0441 alone does not establish execution. |
| Active Directory impact | §§4.3–4.4, pp. 48–59 | Review the internal movement evidence in §4.3. In §4.4.2, p. 59, check that the session belongs to the domain controller. The report supports access to that system without establishing an affected-host count. |

## My contribution

The task IDs follow my confirmed assignment and the NT205 evidence brief (§3, p. 1). The report references identify the group work that each task contributed to. They do not establish individual authorship.

| Task | What I did | Report reference |
| --- | --- | --- |
| AD1 | Helped define the lab scope and identify the web and internal trust boundaries. | §3.1, p. 30 and §4.1, p. 41 |
| AD4 | Tested WordPress administrator access and checked host execution separately. | §4.2, pp. 41–48 |
| AD5 | Performed the lateral movement assessment within the lab. | §4.3, pp. 48–55 |
| AD6 | Verified that access extended to the lab domain controller. | §4.4, pp. 56–59 |
| AD8 | Helped map observed behavior to MITRE ATT&CK and proposed mitigations. | §§5.1–5.2, pp. 64–69 |

[Case study](README.md) · [Proposed verification](verification.md)
