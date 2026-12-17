# NT205 | WordPress and Active Directory proof of concept

**Phạm Hùng Cường · Group 12 · Authorized university lab**

**[Review the lab evidence and try the offline detection PoC](POC.md)** · [Synthetic event log](events.csv) · [Alert results](alerts.csv)

We tested how far a WordPress access-control failure could affect a simulated enterprise network. The group documented three distinct outcomes.

| Layer | Observed in the lab |
| --- | --- |
| WordPress | The MasterStudy LMS test for CVE-2022-0441 resulted in a WordPress administrator account. |
| Web server | A separate session demonstrated host execution. The screenshot does not corroborate the SYSTEM privilege claimed in the narrative. |
| Active Directory | After lateral movement in the lab, the group confirmed a session on the domain controller. |

I helped define the scope, tested the application and host, verified internal and domain controller access, and contributed to the defensive review. The [contribution table and evidence guide](evidence.md) map my work to the original report.

## Original lab evidence

These are flattened excerpts from the Group 12 PDF. Black areas remove commands, account details and identifiers. The page captions supply the host context.

**AD4 · WordPress · p. 43** — The test output reports the Administrator role. It does not show a dashboard login.

![Reported administrator role](proof/wordpress.png)

**AD4 · Web server · pp. 47–48** — The active session returned identity information. The original token field shows a named account, while the narrative claims SYSTEM. The exact privilege remains unresolved.

![Web session with identity values removed](proof/web.png)

**AD5 · Internal workstation · p. 56** — The report identifies this as an active client session.

![Client session on Windows](proof/client.png)

**AD6 · Domain controller · p. 59** — The controller row shows a live SYSTEM session. This row cannot establish the web server's privilege.

![Controller session status and system context](proof/directory.png)

[Evidence register](proof/register.csv) · [Offline sample files and expected results](samples/README.md)

## Lab architecture

The lab used host firewalls to separate two logical zones on a shared virtual network. This diagram shows selected components and their roles. It omits addresses, identifiers and connection paths.

```mermaid
flowchart TB
    N[Shared virtual network] --- W[Web zone]
    N --- I[Internal zone]
    W --- H[Web server]
    H --- A[WordPress with MasterStudy LMS]
    I --- C[Employee workstation]
    I --- D[Active Directory domain controller]
```

Source — Group 12 report, §3.1, PDF p. 30.

The findings apply to this lab configuration. The [remediation checklist](verification.md) describes proposed checks. No post-fix results are claimed.
