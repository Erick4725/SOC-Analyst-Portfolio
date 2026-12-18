# Benign – Windows Endpoint Investigation with Splunk

## Overview

An authorized TryHackMe SOC Level 1 challenge investigating suspicious Windows activity across employee workstations using Splunk. The investigation focused on account anomalies, scheduled task creation, abuse of a legitimate Windows binary and suspected command-and-control (C2) infrastructure.

**Tools:** Splunk Enterprise, SPL, Windows Security event logs, isolated TryHackMe AttackBox.

## Investigation and findings

### 1. Identify an anomalous account

The March 2022 search returned 13,959 events. I used the SPL `rare` command to identify unusual usernames.

```spl
index=* | rare limit=20 UserName
```

The account `Amel1a` appeared once, compared with 1,071 events for `Amelia`. The visually similar username and low frequency make it a suspected impersonation account requiring validation.

![Rare username analysis](screenshots/01_imposter_account_identification.webp)

### 2. Investigate scheduled task activity

```spl
index=*win_eventlogs schtasks UserName="Chris.fort"
```

Windows Security Event ID 4688 (process creation) recorded `schtasks.exe` running under `Chris.fort` on `HR_02` at 2022-03-06 14:23:40 UTC. The command requested creation of a task named `OfficUpdater`, configured to run `update.exe` from the user's AppData Local Temp directory at startup. This is consistent with attempted persistence; successful task registration or execution requires further evidence.

![Scheduled task creation command](screenshots/02_scheduled_task_detection.webp)

### 3. Investigate LOLBin abuse and suspected C2 payload download

```spl
index=*win_eventlogs certutil.exe
```

A single Event ID 4688 showed `certutil.exe` executing under `haroon` on `HR_01` at 2022-03-04 10:38:28 UTC. The command line requested a transfer from `hxxps://controlc[.]com/e4d11035` to a local filename of `benign.exe`, using the legitimate Windows certificate utility. The process event establishes the download attempt, not successful transfer or payload execution.

![Certutil execution and download command](screenshots/03_lolbin_execution_and_c2_payload_download.webp)

### 4. Inspect the referenced artifact

I inspected the intended challenge URL in the isolated AttackBox. The ControlC page displayed a text artifact titled `flag.txt` containing the expected challenge marker. The marker is redacted in the screenshot. This page inspection does not establish that the historical local file `benign.exe` contained executable malware or that it was executed.

![Referenced artifact with challenge marker redacted](screenshots/04_malicious_file_analysis.webp)

## Evidence summary

| Indicator | Observation |
|---|---|
| Events reviewed | 13,959 in March 2022 |
| Suspected impersonation account | `Amel1a` |
| Scheduled task account / host | `Chris.fort` / `HR_02` |
| Scheduled task | `OfficUpdater` |
| Scheduled executable | `update.exe` in user Temp directory |
| Download account / host | `haroon` / `HR_01` |
| Download utility | `certutil.exe` |
| External resource | `hxxps://controlc[.]com/e4d11035` |
| Intended local filename | `benign.exe` |
| Referenced web artifact | `flag.txt` |
| Event ID | 4688 – process creation |

## MITRE ATT&CK mapping

| Technique | Relevance |
|---|---|
| T1036 – Masquerading | Possible account-name impersonation; intent unconfirmed. |
| T1053.005 – Scheduled Task | Startup task creation command, consistent with attempted persistence. |
| T1105 – Ingress Tool Transfer | Certutil command requesting an external file transfer. |
| T1102 – Web Service | Suspected abuse of a legitimate web service in the challenge scenario. |

## Assessment and recommendations

The findings warrant escalation for endpoint investigation. The account anomaly, scheduled task and download involve different identities; a common attacker or causal relationship is not established by the supplied evidence.

- Validate the unusual account against directory records and review authentication and account creation events.
- Inspect scheduled task registration logs (including Event ID 4698 where available), task configuration and the referenced executable on HR_02.
- Correlate the certutil process with proxy, DNS, EDR and file creation telemetry on HR_01; collect and hash any recovered file safely.
- Hunt for similar command lines and the specific external resource across other endpoints. Avoid blocking an entire legitimate service solely on this evidence.
- If compromise is confirmed, isolate affected endpoints and preserve evidence under incident response procedures.

## Skills demonstrated

Splunk SPL, rare-value analysis, Windows Security log investigation, process command-line analysis, scheduled task detection, LOLBin abuse identification, IOC extraction, artifact inspection and incident triage.

## Scope

This investigation was conducted in an authorized TryHackMe training environment. Findings distinguish observed process activity from inferred attacker objectives. Challenge flags are excluded from publication.
