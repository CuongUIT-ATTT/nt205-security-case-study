# Post-remediation checklist

**Status — proposed, unverified.** The report discusses mitigations in §5.2, pp. 67–69. No completed retest is documented here.

For each check, record the review date, expected behavior, observed behavior and a redacted evidence reference. Leave a check open if evidence is missing.

- [ ] **Plugin inventory.** Confirm MasterStudy LMS was removed or updated to an approved release that addresses CVE-2022-0441. Retain the version review.
- [ ] **WordPress roles.** Compare the administrator list with approved assignments. Verify that a standard test user stays unprivileged after a profile change and that an authorized role change appears in the audit log.
- [ ] **Web server privileges.** Review the web service identity and effective permissions against its approved role. Confirm that the service lacks local administrator rights and dashboard file editing is disabled.
- [ ] **Zone separation.** Compare web-to-internal access with the approved traffic list. Confirm that a permitted business flow works and a disallowed administrative flow is blocked and logged.
- [ ] **Directory access.** Review privileged group membership and sign-in records. Confirm that routine accounts lack domain administration rights and privileged sign-ins originate only from approved systems.
- [ ] **Monitoring.** Use synthetic events offline to check that an unexpected administrator grant and an unusual privileged sign-in raise alerts. Retain the alert times and anonymized source labels.

[Case study](README.md) · [Original findings](evidence.md)
