# Windows Threat Detection 3

## Overview

This project documents an endpoint threat investigation conducted in the authorized TryHackMe SOC Level 1 lab, Windows Threat Detection 3. The investigation focuses on suspicious downloads, command-and-control (C2) indicators, and persistence through Windows services, scheduled tasks, Startup folders and Registry Run keys.

**Environment:** Windows lab VM (`THM-DFIR-VM-3`)  
**Tools:** Windows Event Viewer, Sysmon, Windows Security logs, Registry Editor, Command Prompt  
**Assessment:** High potential severity in a real enterprise environment; simulated activity only.

## Investigation objectives

- Identify suspicious file creation and process execution.
- Correlate process and DNS telemetry to identify potential C2 activity.
- Investigate persistence mechanisms and post-reboot execution.
- Document indicators, evidence limitations and recommended response actions.

## Event IDs investigated

| Source | Event ID | Description |
|---|---:|---|
| Sysmon | 1 | Process creation |
| Sysmon | 11 | File creation |
| Sysmon | 22 | DNS query |
| Windows Security | 4697 | Service installation |
| Windows Security | 4698 | Scheduled task creation |
| Sysmon | 13 | Registry value set (additional corroboration to investigate) |

## 1. Suspicious archive download

Sysmon Event ID 11 recorded Chrome creating `URGENT!.zip:Zone.Identifier` in the Administrator Downloads directory on July 2, 2025 at 20:13:55 UTC. This alternate data stream is consistent with a downloaded file being marked with zone information. The event supports the download investigation but does not establish the archive contents or delivery method.

![Suspicious archive download](screenshots/01-suspicious-archive-download.webp)

## 2. C2 malware identification

Sysmon Event ID 1 recorded execution of `C:\Users\Administrator\AppData\Roaming\update.exe` at 20:14:28 UTC. The executable had no populated product, company or description fields in the displayed event. Its location and subsequent DNS activity warranted investigation.

![Suspicious process creation](screenshots/02-c2-malware-identification.webp)

## 3. C2 domain detection

Sysmon Event ID 22 associated the same process GUID and PID (4340) with a DNS query for `route[.]m365officesync[.]workers[.]dev` at 20:14:28.636 UTC. The query status was 9003 (DNS name error), with no returned results. This identifies an attempted lookup, not a confirmed successful C2 connection. The domain is defanged for safe documentation.

![C2 DNS query](screenshots/03-c2-domain-detection.webp)

## 4. Nessie — Windows service persistence

Security Event ID 4697 recorded installation of `Data Protection Service`, referencing `C:\Windows\Help\nessie.exe`. The service was configured for automatic startup (start type 2) under LocalSystem. This configuration could allow the executable to run across reboots with SYSTEM privileges. The screenshot establishes installation, not successful service execution.

![Service installation](screenshots/04-malicious-service-persistence.webp)

## 5. Troy — Scheduled task persistence

Security Event ID 4698 recorded creation of the `\AmazonSync` task with a boot trigger. The displayed task XML does not include its executable action, so the task-to-payload association should be corroborated with the full XML.

![Scheduled task creation](screenshots/05-malicious-scheduled-task-persistence.webp)

Post-reboot Sysmon Event ID 1 shows `C:\Program Files\Common Files\troy.exe` running under `NT AUTHORITY\SYSTEM`, with `svchost.exe` hosting the Schedule service as its parent. This supports scheduled-task execution. The lab validation output was also captured.

![Troy process ancestry](screenshots/06-troy-malware-persistence.webp)

## 6. Odin — Startup folder persistence

Post-reboot Sysmon Event ID 1 shows `explorer.exe` as the parent of `cmd.exe`, which executed `odin.cmd` from the Administrator user's Startup folder. This is consistent with execution at user logon.

![Odin process ancestry](screenshots/07-odin-parent-process-analysis.webp)

The file was located in the Startup directory and manually executed within the isolated lab. Its final output was `Done doing bad stuff!`. This manual validation is distinct from the historical post-reboot event and does not establish destructive activity.

![Odin startup file validation](screenshots/08-odin-startup-folder-persistence.webp)

## 7. Kitten — Registry Run key persistence

Pre-reboot Sysmon Event ID 1 recorded `reg.exe` attempting to add a value named `Basket` under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, referencing `C:\Users\Public\kitten.exe`.

![Registry modification process](screenshots/09-kitten-registry-persistence.webp)

Registry Editor independently showed the `Basket` value present as `REG_SZ`, pointing to the executable with a command-line argument. This corroborates the persistence configuration. The simulated executable was manually validated inside the lab. The screenshots do not establish automatic execution after reboot; a matching Event ID 13 and post-logon process event would strengthen the finding.

![Registry value and lab validation](screenshots/10-kitten-malware-execution.webp)

## Indicators of compromise (lab-specific)

| Indicator | Type | Context |
|---|---|---|
| `URGENT!.zip` | Archive | Suspicious download |
| `update.exe` | Executable | Suspicious process in AppData Roaming |
| `route[.]m365officesync[.]workers[.]dev` | Domain | Attempted C2-related DNS lookup |
| `Data Protection Service` | Service | Nessie persistence |
| `nessie.exe` | Executable | Service payload |
| `AmazonSync` | Scheduled task | Suspected Troy persistence |
| `troy.exe` | Executable | Post-reboot scheduled-service child process |
| `odin.cmd` | Script | Startup folder persistence |
| `Basket` | Registry value | Kitten Run key persistence |
| `kitten.exe` | Executable | Registry-referenced payload |

## MITRE ATT&CK mapping

| Technique | ID | Evidence |
|---|---|---|
| Windows Service | T1543.003 | Nessie service installation |
| Scheduled Task | T1053.005 | Boot-triggered task and Troy process ancestry |
| Registry Run Keys / Startup Folder | T1547.001 | Kitten and Odin persistence configurations |
| Windows Command Shell | T1059.003 | Odin execution through cmd.exe |

A specific C2 protocol technique is not assigned because the DNS lookup alone does not establish the communication protocol or successful command exchange.

## Recommended detection and response

- Correlate Sysmon process creation with DNS events using ProcessGuid.
- Investigate newly installed services and scheduled tasks, especially those referencing unusual executable locations.
- Monitor Startup folders and Run key modifications; correlate changes with subsequent logon execution.
- In a real incident, isolate the affected endpoint as appropriate, preserve logs and relevant artifacts, investigate file hashes and process ancestry, and scope related activity across other endpoints.
- Remove confirmed unauthorized persistence after evidence preservation and validate remediation through subsequent monitoring.

These are proposed response actions, not actions performed during this lab.

## Conclusion

The investigation identified suspicious download and process activity, an attempted DNS lookup associated with a suspected C2 payload, and multiple Windows persistence configurations. Post-reboot telemetry supported execution of Troy and Odin, while Registry Editor corroborated Kitten's Run key configuration. The evidence does not establish successful C2 communication, data exfiltration, or actual destructive impact.

## Skills demonstrated

Windows event log analysis, Sysmon correlation, process ancestry analysis, DNS investigation, IOC identification, persistence detection, MITRE ATT&CK mapping, and evidence-based incident documentation.

## Lab reference

TryHackMe — SOC Level 1 — Windows Security Monitoring — Windows Threat Detection 3. All activity was conducted in an authorized training environment. Challenge flags are excluded from this report and redacted in the accompanying screenshots.
