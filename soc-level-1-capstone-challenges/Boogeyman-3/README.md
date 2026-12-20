# Boogeyman 3 – Active Directory Compromise and Ransomware Threat Investigation

**Analyst:** Erick Hambardzumyan  
**Platform:** TryHackMe – SOC Level 1 Capstone Challenges  
**Room:** [Boogeyman 3](https://tryhackme.com/room/boogeyman3)  
**Status:** Completed  
**Incident dates:** August 29–30, 2023  
**Classification:** Simulated multi-stage Windows domain compromise | Critical severity (analyst assessment)

## Executive summary

Investigated a simulated multi-stage attack against Quick Logistics using Elastic SIEM. The investigation began with a deceptive HTML Application (HTA) disguised as a financial report and progressed through malicious file staging, scheduled-task persistence, suspicious network communications, privilege escalation, credential abuse, lateral movement, a domain controller DCSync attempt and attempted ransomware delivery.

By correlating Sysmon process and network events with PowerShell telemetry across multiple systems, I reconstructed the attack's progression and identified indicators useful for containment and detection. The visibility of domain-level credential access and ransomware preparation supports a critical severity assessment. The supplied evidence does not independently establish successful encryption or the full extent of credential theft.

## Tools and evidence

| Tool or data source | Purpose |
|---|---|
| Elastic SIEM / Kibana Discover | Search and correlate Windows events across systems |
| Kibana Query Language (KQL) | Narrow results by artifact, provider, event type, host and destination |
| Winlogbeat (`winlogbeat-*`) | Centralized Windows event telemetry |
| Sysmon Event ID 1 | Process creation, command lines, process IDs, ancestry, integrity levels and file hashes |
| Sysmon Event ID 3 | Network connection investigation and destination pivoting |
| Windows PowerShell logs | Inspect script execution context and remote command activity |

**Investigation window:** August 29–30, 2023. Event times explicitly labeled UTC in the logs are used in the timeline; the Kibana display timezone is not independently established.

## Investigation findings

### 1. Initial payload execution

I searched for the suspicious financial report filename and inspected the matching process creation record. The report was actually an HTA file with a deceptive double extension.

| Field | Observed value |
|---|---|
| File | `ProjectFinancialSummary_Q3.pdf.hta` |
| Executing process | `mshta.exe` |
| Process ID | 6392 |
| Parent process | `explorer.exe` (PID 2940) |
| User context | Quick Logistics domain user |
| Current directory | `D:\\` |
| Integrity | Medium |

The process ancestry and filename suggest user-initiated execution of a disguised file through a legitimate Windows binary. The drive letter does not, by itself, establish USB delivery or the initial delivery mechanism.

![Initial payload process creation and PID](screenshots/01-initial-payload-execution.webp)

### 2. Malicious file implantation

A subsequent Sysmon process creation record at **23:51:16.738 UTC on August 29** showed `xcopy.exe` (PID 3832) spawned by the original `mshta.exe` process (PID 6392). Its command line identified a copy operation involving `review.dat` from the D: drive into the user's local temporary directory.

This relationship ties the staging attempt to the initial HTA execution. The use of a generic data-file extension and a writable temporary directory makes the artifact worth investigating. Process creation establishes that the copy operation was invoked, not necessarily that the copy succeeded.

![Child process and review.dat file staging evidence](screenshots/02-malicious-file-implantation.webp)

### 3. Scheduled-task persistence

Further process creation telemetry showed PowerShell launched from the original HTA process. Its command line registered a scheduled task named `Review`, configured for a daily 06:00 trigger and referencing `rundll32.exe` and the staged `review.dat` file.

The command indicates an attempt to establish recurring execution through Windows Task Scheduler. An independent task-registration event or task artifact would be needed to verify registration and future execution. The screenshot documents the configured action rather than a separate successful execution of the implanted file.

![PowerShell evidence of scheduled-task persistence](screenshots/03-scheduled-task-persistence.webp)

### 4. Suspicious command-and-control traffic

I filtered Sysmon network connection events by destination IP and port. The results showed repeated connections associated with the lab workstation `WKSTN-0051` and the external endpoint `165[.]232[.]170[.]151:80`.

The filtered view contained **21,252 matching events** across the selected date range. The recurring destination supports investigation of possible command-and-control activity, but the count is a count of matching log records, not confirmed malicious sessions. The screenshot does not expose the initiating process or packet contents, so the connection cannot be conclusively linked to the implanted DLL or a particular C2 protocol from that view alone.

![Sysmon network connection events filtered by suspicious IP and port](screenshots/04-c2-connection.webp)

### 5. Privilege escalation indicators

Searching for `fodhelper.exe` returned three events in the selected window. Two process creation records showed the same Windows binary with different integrity levels (medium and high), followed closely by a PowerShell process referencing encoded registry-resident content.

The activity at approximately **23:54:49 UTC on August 29** is consistent with an attempted User Account Control (UAC) bypass. Registry telemetry and complete parent-child relationships would be needed to verify the exact escalation mechanism. A legitimate binary name alone is not sufficient grounds for a malicious verdict.

![Fodhelper process activity and integrity-level evidence](screenshots/05-privilege-escalation.webp)

### 6. Credential access investigation

A search for `mimikatz` returned 41 matching events. PowerShell engine telemetry recorded a command referencing the Mimikatz GitHub release archive and a local archive named `mimi.zip`.

Additional process records supplied for this investigation show Mimikatz use consistent with pass-the-hash activity involving a domain IT administrator account. The analysis distinguishes tool retrieval attempts, execution and credential reuse from confirmed successful credential extraction. Exact credential values and credential-dumping tool download instructions are intentionally omitted from the public report.

![PowerShell telemetry identifying a credential-access tool retrieval attempt](screenshots/06-credential-dumping.webp)

### 7. Credential reuse and lateral movement

I pivoted from credential-tool activity to host-specific PowerShell events. A record associated with the first workstation showed explicit domain credentials being used in a remote PowerShell command targeting `WKSTN-1327`. Another process record contained evidence consistent with pass-the-hash using an IT administrator identity.

These findings indicate an attempted expansion of access through compromised credentials and remote execution. The precise file-share filename, attacker machine hostname and destination-side parent process are not independently visible in the submitted evidence. Successful access to each remote system should be verified using authentication and destination-side execution logs.

The two screenshots for this stage are withheld from the public evidence set pending credential redaction. No passwords, NTLM credential hashes or encoded credential-bearing content are reproduced here.

### 8. Domain controller DCSync attempt

I filtered the Mimikatz search to the domain controller `DC01.quicklogistics.org`. A Sysmon process creation event at **01:47:57.809 UTC on August 30** showed Mimikatz (PID 6800) running at high integrity under an administrator context, with PowerShell as its parent (PID 4008). The command line referenced DCSync against a domain backup administrator account.

This is significant because unauthorized directory replication can expose domain credential material. The command is direct evidence of a DCSync attempt; the screenshot does not show the resulting credential output.

![Domain controller process event indicating attempted DCSync](screenshots/09-dcsync-attack-detection.webp)

### 9. Ransomware payload detection

The final Sysmon process creation record reviewed was timestamped **01:59:36.244 UTC on August 30**. PowerShell (PID 5148) contained a remote command targeting `WKSTN-0051.quicklogistics.org` and referencing a file named `ransomboogey.exe` from an external host.

The command is consistent with an attempted ransomware payload download. The evidence does not establish that the transfer completed, the binary executed, or files were encrypted. This is best classified as pre-impact ransomware activity requiring urgent containment and further verification.

![Remote PowerShell command referencing a suspected ransomware payload](screenshots/10-ransomware-payload-detection.webp)

## Attack timeline

| Date / time (UTC when available) | Observed event | Assessment |
|---|---|---|
| Aug 29, shortly before 23:51:16 | HTA launched through mshta.exe (PID 6392) | Suspicious initial execution; inferred ordering from parent-child relationship |
| Aug 29, 23:51:16.738 | xcopy.exe created under mshta.exe | File staging attempt |
| Aug 29, time not visible | PowerShell command to register Review scheduled task | Persistence attempt |
| Aug 29, 23:54:49 | Fodhelper and subsequent PowerShell activity | Suspected UAC bypass |
| Within investigation window; exact time not visible | Mimikatz retrieval, credential reuse and remote PowerShell evidence | Credential access and lateral movement investigation |
| Aug 30, 01:47:57.809 | Mimikatz DCSync command on domain controller | Domain credential access attempt |
| Aug 30, 01:59:36.244 | PowerShell remote ransomware download command | Possible ransomware preparation |
| Aug 30, 02:08–02:13 (displayed time) | Sample repeated network connections to external endpoint | Suspected C2; first connection time not established |

## Indicators and investigative pivots

| Type | Indicator | Context |
|---|---|---|
| Filename | `ProjectFinancialSummary_Q3.pdf.hta` | Disguised first-stage HTA |
| Filename | `review.dat` | Staged file referenced by scheduled task |
| Scheduled task | `Review` | Persistence command |
| IP and port | `165[.]232[.]170[.]151:80` | Suspicious network destination in lab |
| Tool | `mimikatz.exe` | Credential access and abuse telemetry |
| File MD5 | `29efd64dd3c7fe1e2b022b7ad73a1ba5` | Mimikatz image hash visible in Sysmon; not a credential hash |
| Domain | `ff[.]sillytechninja[.]io` | Suspected ransomware download source |
| Filename | `ransomboogey.exe` | Referenced ransomware payload |
| Hosts | `WKSTN-0051`, `WKSTN-1327`, `DC01` | Investigation scope and remote execution targets |

These are lab-specific indicators, not verified current real-world threat intelligence. External destinations are defanged in the text. Legitimate Windows executables are behavioral pivots and should not be blocked solely by name.

## MITRE ATT&CK mapping

| Technique | ID | Evidence or assessment |
|---|---|---|
| Masquerading | T1036 | HTA disguised with a PDF double extension |
| Mshta | T1218.005 | Observed execution of suspicious HTA |
| PowerShell | T1059.001 | Observed script and command-line activity |
| Scheduled Task | T1053.005 | Task registration attempt |
| Rundll32 | T1218.011 | Referenced scheduled-task action; independent execution not verified |
| Bypass User Account Control | T1548.002 | Fodhelper activity with differing integrity levels |
| Ingress Tool Transfer | T1105 | Credential tool and suspected ransomware download commands |
| OS Credential Dumping | T1003 | Credential-access tool activity; actual extracted output not shown |
| Pass the Hash | T1550.002 | Credential reuse command in supplied evidence |
| Windows Remote Management | T1021.006 | PowerShell remoting consistent with WinRM; transport not independently verified |
| DCSync | T1003.006 | Observed directory replication credential-access attempt |
| Data Encrypted for Impact | T1486 | Possible intended impact; encryption not observed |

## Detection and response recommendations

### Detection opportunities

- Correlate process creation and parent process identifiers for unusual HTA execution, child copy utilities and PowerShell activity.
- Investigate task creation events (such as Windows Security Event ID 4698 where enabled) with unexpected executable paths or user-writable directories.
- Correlate Fodhelper process events, integrity transitions and registry changes with suspicious PowerShell activity.
- Investigate unusual outbound destinations using process identifiers, destination ports, recurrence and endpoint context.
- Monitor credential-access tooling and suspicious remote PowerShell alongside authentication and destination-side execution events.
- Review directory-service replication activity, including Event ID 4662 where the necessary auditing is configured, and validate replication permissions and expected service identities.
- Correlate suspicious payload retrieval with file creation, endpoint security alerts and any evidence of widespread file modifications.

### Incident response

1. Isolate affected endpoints as appropriate and preserve relevant endpoint, network, authentication and domain-controller telemetry.
2. Scope additional potentially affected hosts and accounts using the observed indicators and behavioral pivots.
3. Coordinate credential resets, access revocation and privileged-account recovery with the identity team; investigate directory replication permissions and possible domain-wide compromise.
4. Remove confirmed malicious artifacts and persistence only after evidence collection and scoping.
5. Restrict suspicious external communications, review remote administration paths and verify endpoint protections.
6. Protect backups, verify restoration readiness and check for ransomware execution or encryption before declaring recovery complete.

These are recommended actions for the simulated incident, not actions performed against production systems.

## Conclusion and lessons learned

The lab demonstrates how a single suspicious process can become the starting point for a multi-host investigation. Process lineage provides context for initial execution and persistence, network telemetry adds infrastructure pivots, and PowerShell and authentication evidence help scope credential abuse and lateral movement. Domain controller DCSync attempts substantially increase the potential impact of the incident.

This case strengthened my skills in Elastic SIEM, KQL, Windows and Active Directory threat hunting, process correlation, privilege escalation detection, credential access investigation, lateral movement analysis and ransomware precursor identification.

## Evidence handling

This report describes an authorized TryHackMe training scenario, not a production breach. Selected screenshots illustrate the investigation rather than provide a challenge answer key. Two credential-bearing screenshots are withheld from publication. File hashes are distinguished from credential hashes, and attempted behavior is distinguished from verified outcomes.
