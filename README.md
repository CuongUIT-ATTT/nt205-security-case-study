# NT205 | WordPress and Active Directory proof of concept

**Phạm Hùng Cường · Group 12 · Authorized university lab**

**[Review the lab evidence and try the offline detection PoC](POC.md)** · [Synthetic event log](events.csv) · [Alert results](alerts.csv)

We tested how far a WordPress access-control failure could affect a simulated enterprise network. The group documented three distinct outcomes.

| Layer | Observed in the lab |
| --- | --- |
| WordPress | The MasterStudy LMS test for CVE-2022-0441 resulted in a WordPress administrator account. |
| Web server | A separate check confirmed code execution on the host under the SYSTEM identity. This required additional steps beyond the plugin flaw. |
| Active Directory | After lateral movement in the lab, the group confirmed a session on the domain controller. |

I helped define the scope, tested the application and host, verified internal and domain controller access, and contributed to the defensive review. The [contribution table and evidence guide](evidence.md) map my work to the original report.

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
