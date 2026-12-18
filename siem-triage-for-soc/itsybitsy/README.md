# ItsyBitsy – C2 Communication Investigation

## Overview

An authorized TryHackMe SOC Level 1 challenge investigating an IDS alert for suspected command-and-control (C2) activity associated with an HR user. The investigation uses historical HTTP connection logs in Elastic to identify the suspected endpoint, suspicious Windows utility, external destination and accessed artifact.

**Tools:** Elastic Stack, Kibana Discover, KQL, HTTP connection logs, isolated TryHackMe AttackBox.

## Investigation and findings

### 1. Identify anomalous source traffic

The selected March 2022 time window returned 1,482 events. The source IP field statistics showed `192.166.65.52` (99.6%) and `192.166.65.54` (0.4%) in the 500-record sample. The less frequent address was investigated as a lead, not treated as malicious solely because of its rarity.

![Source IP distribution](screenshots/01_suspected_host_ip.webp)

### 2. Investigate suspicious HTTP activity

Filtering the suspected address returned two records. An expanded record showed the `bitsadmin` user agent, HTTP status 200 and a URI associated with the external resource. BITSAdmin is a legitimate Windows utility that can be abused for file transfers. The user agent suggests its use but does not independently establish process execution.

```kql
source_ip: 192.166.65.54
```

![BITSAdmin user agent](screenshots/02_suspicious_binary_detection.webp)

### 3. Identify the suspected C2 destination

Both matching records referenced `pastebin[.]com`. This is a legitimate service that can also be abused to host attacker-controlled content. The scenario and unusual user agent provide context for investigating this particular resource.

```kql
source_ip: 192.166.65.54 AND host: "pastebin.com"
```

![C2 domain](screenshots/03_c2_domain_identification.webp)

### 4. Reconstruct the resource URL

The `uri` field contained `/yTg0Ah6a`. Combining it with the host identified `pastebin[.]com/yTg0Ah6a` (defanged).

![C2 resource URI](screenshots/04_c2_full_url_identification.webp)

### 5. Validate the referenced artifact

The intended challenge resource was inspected in the isolated AttackBox. The page title identified `secret.txt`, and its content contained the expected challenge marker. The marker is redacted in the portfolio evidence. The page was inspected as a training artifact, not executed.

![Referenced file, challenge marker redacted](screenshots/05_suspicious_file_identification.webp)

## Evidence summary

| Indicator | Observation |
|---|---|
| Suspected source IP | `192.166.65.54` |
| User agent | `bitsadmin` |
| External domain | `pastebin[.]com` |
| Resource | `pastebin[.]com/yTg0Ah6a` |
| Referenced file | `secret.txt` |
| HTTP response | 200 OK |
| Observed event time | March 10, 2022, 03:23:11.924911 (Kibana display time) |

## MITRE ATT&CK mapping

| Technique | Relevance |
|---|---|
| T1197 – BITS Jobs | Suspected BITS-related transfer based on the user agent; endpoint validation required. |
| T1102 – Web Service | Suspected abuse of a legitimate web service for C2 in the challenge scenario. |
| T1071.001 – Web Protocols | HTTP traffic associated with the suspected C2 resource. |
| T1105 – Ingress Tool Transfer | Possible inbound file transfer; actual payload delivery and execution are not established by these logs alone. |

## Assessment and recommendations

The HTTP evidence supports escalation of the suspected C2 alert for endpoint investigation. The two records share a displayed timestamp; they should not automatically be interpreted as two independent transfers. The available evidence does not establish malware execution, persistence, or data exfiltration.

- Validate endpoint ownership and correlate EDR, process creation and BITS operational logs.
- Inspect BITS jobs, downloaded files and relevant process ancestry.
- Search for the specific resource and related indicators across other endpoints and proxy logs.
- If compromise is confirmed, isolate the affected host and preserve evidence according to incident response procedures.
- Tune detections around unusual BITS-related user agents and suspicious web-service access rather than treating all Pastebin traffic as malicious.

## Skills demonstrated

KQL filtering, source IP frequency analysis, HTTP metadata inspection, user-agent analysis, IOC extraction, C2 investigation, evidence correlation and incident triage.

## Scope

This investigation was conducted in an authorized TryHackMe training environment. Findings are limited to the supplied evidence; challenge flags are excluded from publication.
