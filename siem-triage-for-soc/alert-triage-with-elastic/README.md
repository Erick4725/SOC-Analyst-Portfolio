# Alert Triage With Elastic

**Platform:** TryHackMe — SOC Level 1 | SIEM Triage for SOC  
**Environment:** Simulated incident investigation  
**Tools:** Elastic/Kibana Discover, KQL, Windows Security logs, Sysmon, HTTP access logs

## Overview

This investigation correlated web requests and Windows endpoint telemetry to reconstruct suspected Exchange exploitation, web shell activity, account creation, privileged group modifications, and attempted data staging. The objective was to identify suspicious behavior, establish a timeline, and recommend containment based on the available evidence.

## Investigation methodology and findings

### 1. Suspected ProxyLogon exploitation

```kql
_index:weblogs and client.ip:203.0.113.55 and http.request.method:POST
```

Three POST requests targeted `/ecp/proxyLogon.ecp` between 04:38:40 and 04:43:54 on July 20, 2025. All returned HTTP 200 and used `python-requests/2.25.1`, suggesting automated activity. These requests alone do not prove successful exploitation.

![ProxyLogon requests](screenshots/01_proxylogon_exploitation_attempt.webp)

### 2. Web shell investigation

```kql
_index:weblogs and errorEE.aspx
```

The search returned 20 matching documents. Requests from the same source IP targeted `errorEE.aspx` with command parameters including `whoami`, `hostname`, `ipconfig`, `netstat`, and `net user`. At 04:45:50, a request supplied `hostname` and received HTTP 200. This pattern is consistent with web shell-based reconnaissance; HTTP status alone does not establish command output.

![Web shell activity](screenshots/02_web_shell_command_execution.webp)

### 3. Suspicious account creation

```kql
@timestamp >= "2025-07-20T05:13:10.000" AND winlog.channel: Security AND winlog.task: "User Account Management"
```

The query returned 23 documents. Windows Security Event ID **4720** identified account creation at 05:13:10.009, record ID `17229`.

![Account creation event](screenshots/03_account_creation_event_identification.webp)

```kql
winlog.event_id: 4720
```

Filtering directly on the event ID isolated one event. The `winlog.event_data.TargetUserName` field identified the new account as `svc_backup`.

![Suspicious account](screenshots/04_suspicious_account_svc_backup.webp)

### 4. Remote access and privileged group changes

Process creation telemetry showed `net.exe` modifying the Remote Desktop Users group for `svc_backup` at 05:13:22.251. A corresponding security group membership event followed at 05:13:22.336, supporting the observed change.

![Remote desktop group modification](screenshots/05_remote_desktop_group_modification.webp)

```kql
winlog.event_id: 4732
```

Three group membership events were returned. The Administrators group event occurred at 05:13:28.091, record ID `17254`, with target group SID `S-1-5-32-544`. This is consistent with granting administrative privileges in the scenario; the displayed event excerpt does not independently show the member identity.

![Administrators group modification](screenshots/06_administrative_privilege_escalation.webp)

### 5. Potential data staging

```kql
process.name: "Rar.exe"
```

Two events showed WinRAR process creation and termination. At 05:17:55.918, the command line targeted `C:\Temp\finance_it_archive.rar` using password-protected archiving options and source paths `C:\Users\asmith\Documents\*` and `C:\IT\Admin\Scripts\*`. The parent process was `cmd.exe`. This indicates attempted collection and staging; archive creation success and external transfer were not independently verified.

![Archive creation](screenshots/07_suspicious_archive_creation.webp)

## Incident timeline

All times are as displayed in Elastic on July 20, 2025.

| Time | Observed activity |
|---|---|
| 04:38:40–04:43:54 | Three suspicious ProxyLogon POST requests |
| 04:45:31–04:46:13 | Web shell requests containing discovery commands |
| 05:13:10.009 | Creation of `svc_backup` |
| 05:13:22.251–05:13:22.336 | Remote Desktop Users group modification |
| 05:13:28.091 | Administrators group membership event |
| 05:17:55.918 | WinRAR process launched to stage documents and scripts |

## Indicators and investigation pivots

| Indicator | Context |
|---|---|
| `203.0.113.55` | Source IP in simulated web logs (documentation-range address) |
| `/ecp/proxyLogon.ecp` | Suspected exploitation endpoint |
| `errorEE.aspx` | Suspected web shell |
| `python-requests/2.25.1`, `curl/8.14.1` | Observed HTTP user agents |
| `svc_backup` | Newly created account |
| `finance_it_archive.rar` | Suspected staging archive |
| 4720, 4732 | Windows account creation and local group membership events |

## MITRE ATT&CK mapping

| Technique | ID | Evidence / interpretation |
|---|---|---|
| Exploit Public-Facing Application | T1190 | Suspected ProxyLogon requests |
| Web Shell | T1505.003 | Command-bearing ASPX requests |
| System Information Discovery | T1082 | `hostname` request |
| Local Account | T1136.001 | New account creation, consistent with local account activity |
| Additional Local or Domain Groups | T1098.007 | Remote Desktop Users and Administrators group changes |
| Archive via Utility | T1560.001 | WinRAR command line |

## Recommended response

- Escalate the correlated activity as a suspected high-severity compromise.
- Isolate affected systems and preserve web, endpoint, and authentication logs.
- Investigate and disable unauthorized accounts and revoke unauthorized group memberships.
- Locate and preserve the suspected web shell and archive; verify file creation and integrity.
- Review Exchange patch status and investigate other systems for related activity.
- Review outbound network telemetry to determine whether data was transferred.

## Skills demonstrated

- Elastic Discover and KQL filtering across multiple log sources.
- HTTP request analysis and suspected web shell detection.
- Windows Security and Sysmon event correlation.
- Account creation, privileged group modification, and process command-line analysis.
- Incident timeline reconstruction, ATT&CK mapping, and evidence-based escalation.

## Conclusion

The evidence supports a suspected multi-stage compromise progressing from suspicious web requests to endpoint account manipulation and potential data staging. The investigation does not establish the precise exploited vulnerability, successful remote desktop access, or completed exfiltration. This write-up documents a simulated TryHackMe investigation, not a production incident.
