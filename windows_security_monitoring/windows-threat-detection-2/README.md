# Windows Threat Detection 2

**Platform:** TryHackMe | **Learning path:** SOC Level 1 | **Module:** Windows Security Monitoring

## Overview

This lab investigates post-compromise Windows activity through endpoint telemetry, focusing on discovery, collection, suspected exfiltration, and ingress tool transfer. The objective is to identify suspicious behavior, correlate process and DNS events, and distinguish observed evidence from inferred attacker objectives.

## Tools and environment

- Windows Event Viewer and Sysmon Operational logs (`Microsoft-Windows-Sysmon/Operational`)
- Windows command prompt and Certutil
- TryHackMe isolated Windows lab host: `THM-DFIR-VM-2`
- Sysmon Event ID 1 (Process Create), Event ID 22 (DNS Query); Event ID 11 (File Create) as a follow-up evidence source

## 1. Detecting Discovery (Task 3)

### Security software discovery

I examined Sysmon Event ID 1 and identified a child process event whose parent was `C:\Windows\System32\cmd.exe`. The parent command line used `tasklist /v` and `findstr MsSense.exe` to search running processes for Microsoft Defender for Endpoint's sensor. The fallback message was `No MS Defender EDR`.

This is consistent with security software discovery: malware may inspect endpoint defenses before performing additional actions. The event establishes that the check was invoked, not whether Defender was installed, active, or disabled. The visible event does not establish the full ancestry back to the malware.

![Security software discovery](screenshots/01-security-software-discovery.webp)

### Suspicious DNS activity

I reviewed Sysmon Event ID 22 and identified a DNS request associated with the double-extension executable `invoice.pdf.exe`.

| Field | Observed value |
|---|---|
| Image | `C:\Users\Administrator\Desktop\Practice\Task 3\invoice.pdf.exe` |
| Process ID | `6692` |
| Query name | `exfil.beecz.cafe` |
| Query status | `9003` (DNS name error / NXDOMAIN) |
| UTC time | 2026-12-05 23:23:31.840 |

The executable's name and destination are suspicious in the lab context. The failed DNS lookup is evidence of attempted resolution, not proof of a successful connection or transmission of discovery data.

![Discovery malware DNS query](screenshots/02-discovery-malware-dns-query.webp)

## 2. Detecting Collection (Task 5)

### Local data staging

I examined Sysmon Event ID 1 and identified `C:\Windows\System32\xcopy.exe` (PID 6136) targeting the Google Chrome default user profile (`C:\Users\Administrator\AppData\Local\Google\Chrome\User Data\Default`) and a temporary staging destination:

`C:\Users\ADMINI~1\AppData\Local\Temp\2\staging_58f1\browser`

The process ran at high integrity. Copying browser profile data into a temporary staging folder is consistent with attempted collection of potentially sensitive local data, such as browsing history and cookies. The process event records the intended operation, not successful copying or credential theft. File creation telemetry would be needed to verify the outcome. Targeted document extensions and clipboard collection are not established by the supplied evidence.

![Data collection detection](screenshots/03-data-collection-detection.webp)

### Suspected exfiltration destination

I reviewed Sysmon Event ID 22 and identified a DNS query from `stealer.exe` to an Amazon S3 hostname.

| Field | Observed value |
|---|---|
| Image | `C:\Users\Administrator\Desktop\Practice\Task 5\stealer.exe` |
| Process ID | `1888` |
| Query name | `collecteddata-storage-2025.s3.amazonaws.com` |
| Query status | `0` (successful DNS resolution) |
| UTC time | 2026-12-06 01:12:53.333 |

The query occurred approximately two seconds after the browser profile copy process was created and is consistent with a potential cloud-storage exfiltration destination in the simulated scenario. Successful DNS resolution does not establish an upload, and the screenshot does not directly link the earlier xcopy process to this stealer instance. Network, proxy, or cloud access logs would be required to confirm a transfer.

![Suspected exfiltration destination](screenshots/04-data-exfiltration-detection.webp)

## 3. Ingress Tool Transfer (Task 6)

I used Certutil in the lab to request the resource `http://appsforfree.thm/trojan.exe` with the `-urlcache` and `-f` options. The terminal reported successful completion and returned a lab flag rather than demonstrating execution of a malicious payload.

Certutil is a legitimate Windows certificate utility that can also retrieve remote content. This exercise illustrates how trusted system binaries can be repurposed for ingress tool transfer. Other methods discussed in the room include Chrome, curl and PowerShell Invoke-WebRequest; the supplied screenshot documents Certutil specifically.

![Ingress tool transfer demonstration (flag redacted)](screenshots/05-ingress-tool-transfer.webp)

## Evidence timeline

| UTC timestamp | Evidence | Observation |
|---|---|---|
| 2026-12-05 23:23:31 (displayed event time) | Sysmon 1 | Defender sensor discovery command in parent process |
| 2026-12-05 23:23:31.840 | Sysmon 22 | `invoice.pdf.exe` queried suspicious domain; lookup failed |
| 2026-12-06 01:12:51.407 | Sysmon 1 | `xcopy.exe` targeted Chrome profile data for local staging |
| 2026-12-06 01:12:53.333 | Sysmon 22 | `stealer.exe` resolved S3 hostname |
| Not recorded | CMD output | Certutil retrieved lab response |

These are separate lab exercises, not a verified continuous intrusion. The first timestamp is the Event Viewer displayed time; its raw UTC field is not visible.

## Indicators and investigation artifacts

| Type | Value |
|---|---|
| Suspicious executable | `invoice.pdf.exe` |
| Suspicious executable | `stealer.exe` |
| DNS indicator | `exfil[.]beecz[.]cafe` |
| Potential cloud destination | `collecteddata-storage-2025[.]s3[.]amazonaws[.]com` |
| Staging directory | `staging_58f1` |
| Lab transfer destination | `appsforfree[.]thm/trojan.exe` |
| Utilities of interest | `cmd.exe`, `tasklist.exe`, `findstr.exe`, `xcopy.exe`, `certutil.exe` |

These are lab-specific investigation artifacts. Legitimate utilities and cloud services are not inherently malicious.

## MITRE ATT&CK mapping

| Technique | ID | Evidence / confidence |
|---|---|---|
| Security Software Discovery | T1518.001 | Defender sensor process search |
| Windows Command Shell | T1059.003 | Parent command interpreter |
| Data from Local System | T1005 | Browser profile copy command; intended collection |
| Local Data Staging | T1074.001 | Temporary staging destination |
| Exfiltration to Cloud Storage | T1567.002 | Potential objective; DNS evidence only |
| Ingress Tool Transfer | T1105 | Controlled Certutil retrieval demonstration |

## Detection opportunities

| Telemetry | Detection hypothesis |
|---|---|
| Sysmon 1 | Unexpected command shells enumerating security software, especially with suspicious parent processes |
| Sysmon 1 and 11 | Browser profile or sensitive file-copy commands targeting temporary staging folders, correlated with resulting file creation |
| Sysmon 22 | Suspicious executables resolving rare or unexpected external domains |
| Sysmon 1, 3 and 11 (where enabled) | Certutil or other download-capable utilities retrieving unusual resources, correlated with network and file activity |

Tune detections against normal administrative activity and approved software. Correlate by host, timestamp, ProcessGuid and process ancestry rather than relying on process names alone.

## Incident response recommendations

For an equivalent real-world incident, isolate the affected endpoint as appropriate, preserve event logs and suspicious files, obtain hashes, investigate process ancestry, verify staged file creation, and review network or proxy logs for actual transfers. Scope related activity across other endpoints and block confirmed malicious indicators according to organizational policy. Escalate suspected sensitive-data exposure for further investigation.

## Key takeaways

- Investigated Windows post-compromise behavior using Sysmon process and DNS telemetry.
- Recognized security software discovery and local browser profile staging.
- Identified potential exfiltration destinations while distinguishing DNS resolution from confirmed data transfer.
- Examined legitimate Windows utility abuse in a controlled environment.
- Mapped observed and suspected behaviors to MITRE ATT&CK and developed detection hypotheses.

*Educational investigation conducted in a TryHackMe lab. Findings are limited to the supplied screenshots; no production systems were investigated.*
