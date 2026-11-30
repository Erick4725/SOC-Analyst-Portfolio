# Windows Logging for SOC

## Overview

Completed a simulated Windows endpoint investigation in TryHackMe's SOC Level 1 learning path. Analyzed Windows Security logs, Sysmon telemetry and PowerShell command history to identify suspicious authentication, account changes, malware execution, persistence and potential command-and-control (C2) activity.

- **Platform:** TryHackMe — Windows Logging for SOC
- **Host:** THM-PC
- **Tools:** Windows Event Viewer, Sysmon, PowerShell
- **Assessment:** High severity for the suspected compromise scenarios; lab environment only

## Investigation objectives

- Identify brute-force authentication patterns and correlate successful logons with account changes.
- Trace a suspicious executable from download to execution and subsequent activity.
- Identify persistence artifacts and suspicious outbound connections.
- Collect PowerShell command history and understand its evidentiary limitations.

## Event IDs investigated

| Source | Event ID | Description |
| --- | --- | --- |
| Windows Security | 4625 | Failed logon |
| Windows Security | 4624 | Successful logon |
| Windows Security | 4720 | User account creation |
| Windows Security | 4732 | Member added to local security-enabled group |
| Sysmon | 1 | Process creation |
| Sysmon | 15 | File stream creation and hash |
| Sysmon | 11 | File creation |
| Sysmon | 3 | Network connection |
| Sysmon | 22 | DNS query |

## Investigation 1 — Authentication and account persistence

### 1. Failed logon analysis

Filtered Security events for ID 4625. Numerous failures occurred within seconds on May 17, 2025. The selected event identifies source IP `10.10.53.248`, consistent with the lab's brute-force scenario. The filtered view reports 84 events; this does not establish that every event originated from that IP.

![Failed logon analysis](screenshots/01-failed-logon-analysis.png)

### 2. Successful logon

Event 4624 records a successful logon for `THM-PC\Administrator` at 22:53:41 with Logon ID `0x183C36D`, shortly after the observed failures. This is a suspected compromised session. The screenshot does not display the source IP or Logon Type 10; those fields should be checked in the full event to confirm RDP attribution.

![Successful logon](screenshots/02-successful-rdp-logon.png)

### 3. Suspicious account creation

Event 4720 records creation of `svc_sysrestore` at 22:54:58. Its subject Logon ID matches `0x183C36D`, linking the account creation to the successful session.

![Account creation](screenshots/03-suspicious-account-creation.png)

### 4. Local group modification

Event 4732 shows additions to Backup Operators at 22:55:12 and Remote Desktop Users at 22:55:24. The Remote Desktop Users member SID matches the newly created account (RID 1013). The Backup Operators member SID is not visible and requires verification. These changes are consistent with attempted persistence and expanded access.

![Group modification](screenshots/04-privileged-group-modification.png)

## Investigation 2 — Malware execution and persistence

### 5. Suspicious process creation

Sysmon Event 1 records execution of `C:\Users\sarah.miller\Downloads\ckjg.exe` on May 18, 2025 at 16:08:43 UTC. The executable ran under `THM-PC\sarah.miller`, with `explorer.exe` as its parent and medium integrity. The event records PID `1460`, original filename `Stub.exe` and executable hashes.

![Process creation](screenshots/05-suspicious-process-creation.png)

### 6. Download origin

Sysmon Event 15 captures the executable's `Zone.Identifier` alternate data stream. ZoneId 3 and the HostUrl field identify an internet-origin download. The recorded URL, defanged for safe documentation, is `hxxp://gettsveriff[.]com/bgj3/ckjg.exe`.

![Download origin](screenshots/06-suspicious-file-download-analysis.png)

### 7. Startup persistence

Sysmon Event 11 shows the same executable and PID creating the following file at 16:08:46 UTC:

```text
C:\Users\sarah.miller\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\DeleteApp.url
```

The matching ProcessGuid links the file creation to the executable. Placement in the Startup folder is consistent with attempted logon persistence; subsequent execution of the shortcut is not established.

![Startup persistence](screenshots/07-persistence-file-creation.png)

### 8. Suspicious outbound connection

Sysmon Event 3 records an initiated TCP connection from `10.10.57.125:50558` to `193.46.217.4:7777` by `ckjg.exe`. The process identity and unusual destination port support suspected C2 activity, although the connection alone does not prove C2 protocol or data transfer.

![Network connection](screenshots/08-c2-network-connection.png)

### 9. DNS correlation

Sysmon Event 22 records a successful DNS query for `hkfasfsafg[.]click`, resolving to `193.46.217.4`. The same ProcessGuid and PID link the query to the executable and the outbound connection. The DNS event precedes the connection according to the embedded UTC timestamps.

![DNS query](screenshots/09-malicious-dns-query.png)

## Investigation 3 — PowerShell forensic artifacts

### 10. Interactive command history

Retrieved the current Administrator profile's PSReadLine history using:

```powershell
Get-Content "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
```

The history contains system information queries, DNS configuration commands, scheduled-task administration and analyst commands. These entries demonstrate the value of collecting interactive command history but do not independently establish malicious activity. History can be incomplete or altered and does not prove successful execution. In a real investigation, correlate with PowerShell Event IDs 4103 and 4104 where enabled, Security 4688 and Sysmon telemetry.

![PowerShell history](screenshots/10-powershell-history-analysis.png)

## Malware activity timeline

Embedded Sysmon UTC timestamps are used rather than Event Viewer's display times.

| Time (UTC), May 18, 2025 | Event | Activity |
| --- | --- | --- |
| 16:07:38 | 15 | Download-origin stream recorded |
| 16:08:43 | 1 | `ckjg.exe` executed |
| 16:08:46 | 11 | Startup shortcut created |
| 16:08:57 | 22 | Suspicious DNS query |
| 16:09:01 | 3 | Outbound TCP connection |

The authentication and malware investigations are treated as separate scenarios because the supplied evidence does not establish a causal link between them.

## Indicators and artifacts

| Type | Value |
| --- | --- |
| Suspected brute-force source | `10.10.53.248` |
| Suspected compromised account | `THM-PC\Administrator` |
| Newly created account | `svc_sysrestore` |
| Suspicious executable | `ckjg.exe` |
| Original filename | `Stub.exe` |
| Download domain | `gettsveriff[.]com` |
| DNS domain | `hkfasfsafg[.]click` |
| Suspected C2 endpoint | `193.46.217.4:7777` |
| Persistence artifact | `DeleteApp.url` in user Startup folder |

Indicators are lab observations, not independently verified threat intelligence.

## MITRE ATT&CK mapping

| Technique | ID | Evidence / confidence |
| --- | --- | --- |
| Brute Force | T1110 | Repeated failed logons; suspected |
| Valid Accounts: Local Accounts | T1078.003 | Suspected compromised Administrator session |
| Create Account: Local Account | T1136.001 | Event 4720 |
| Account Manipulation: Additional Local or Domain Groups | T1098.007 | Event 4732 |
| User Execution: Malicious File | T1204.002 | Explorer-parented suspicious executable; inferred user action |
| Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | T1547.001 | Startup shortcut creation |

Potential C2 is not assigned a specific protocol technique without additional evidence.

## Recommended response actions

- Isolate affected endpoints and preserve relevant logs and forensic artifacts.
- Investigate the source of failed logons, validate RDP session details and review other successful sessions.
- Disable unauthorized accounts, review group membership and rotate compromised credentials.
- Collect and hash the suspicious executable and startup artifact for safe analysis.
- Investigate and, where appropriate, block suspicious destinations; hunt for related indicators across endpoints.
- Enable appropriate PowerShell and process auditing, and monitor for recurring authentication and persistence patterns.

These are proposed response actions, not actions performed during the lab.

## Skills demonstrated

Windows event log analysis · Authentication investigation · Sysmon event correlation · Process analysis · Malware download tracing · Persistence detection · DNS and network telemetry analysis · PowerShell forensic artifact collection · MITRE ATT&CK mapping · Incident documentation

## Conclusion

The lab demonstrates how correlating authentication records, account changes, process creation, file activity and network telemetry can reconstruct suspicious behavior. The evidence supports suspected account compromise and malware persistence with potential C2 activity, while distinguishing observed facts from conclusions requiring additional validation.
