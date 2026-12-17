# Proof of concept | What changed, and how would we detect it?

## 1. Evidence from the original lab

These short excerpts preserve the original Vietnamese wording. The English column explains what each observation establishes. Each row needs its own evidence.

| NT205 Group 12 report | Original excerpt | What it shows |
| --- | --- | --- |
| §4.2.1, p. 43 | “tạo được tài khoản admin trên web” | The MasterStudy LMS test for CVE-2022-0441 produced a WordPress administrator account. No operating system privilege follows from this observation alone. |
| §4.2.3, pp. 47–48 | “Session đầu tiên với quyền SYSTEM trên máy chủ Web” | The narrative claims SYSTEM. The web session on p. 48 shows a named account in the token field. The session supports execution, but its claimed privilege remains unverified. |
| §4.4.2, p. 59 | “tìm thấy sessions từ DC” | The group identified a session from the domain controller after lateral movement. This establishes access in the lab. |

See the [four redacted screenshots](README.md) and [page register](proof/register.csv). The [evidence guide](evidence.md) identifies my assignments and the surrounding sections.

## 2. Offline detection exercise

[Open the sample pack](samples/README.md) for separate test inputs and an answer key.

**All eight events are synthetic.** They test two proposed detection rules. They do not reconstruct the original incident, demonstrate host execution or establish that any fix worked.

Open [events.csv](events.csv) in GitHub or a spreadsheet. Use the following filters independently, starting with all rows each time. The only approved origin for a privileged directory sign-in in this example is **admin_station**.

| Rule | Keep only rows that meet every condition |
| --- | --- |
| R1 — Unapproved administrator grant | Successful WordPress role change from a non-administrator role to Administrator with missing approval. |
| R2 — Unexpected privileged sign-in | Successful directory sign-in as Administrator from an origin outside the approved list. |

Before opening the results, note the matching event IDs. Compare E02 with E03 to isolate approval status, and E07 with E08 to distinguish an attempt from a successful sign-in.

<details>
<summary>Reveal the results and controls</summary>

| Alert | Evidence | First review step |
| --- | --- | --- |
| R1 · E03 · 09:02 UTC | DemoC moved from Subscriber to Administrator without recorded approval. | Check the authorization record and identify who granted the role. |
| R2 · E08 · 09:07 UTC | DemoH signed in successfully as an administrator from the web zone. | Check the source classification and whether an approved exception exists. |

E01 never reached Administrator. E02 had approval. E04 and E07 were denied. E05 used the approved origin. E06 was a standard user. These six controls produced no alerts under the two rules.

The [offline results](alerts.csv) contain the two matching rows. The identities differ, so timing alone cannot link these events to one actor. Denied attempts may still warrant a separate rule.

</details>

## 3. Test the rules yourself

In a local copy, mark E03 as approved and change the origin of E08 to admin_station. Reapply both filters. The expected result is zero alerts. Restore either original value to bring back just its corresponding alert.

[Case study](README.md) · [Proposed post-remediation checks](verification.md)
