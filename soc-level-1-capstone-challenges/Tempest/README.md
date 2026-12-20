# Tempest – Full Attack-Chain Incident Investigation

**Analyst:** Erick Hambardzumyan  
**Platform:** TryHackMe – SOC Level 1 Capstone Challenges  
**Status:** Completed  
**Incident date:** June 20, 2022  
**Classification:** Simulated Windows endpoint compromise | Critical severity (analyst assessment)

## Executive summary

Investigated a simulated multi-stage Windows compromise using endpoint logs, packet captures, decoded payloads and hash-based threat intelligence. Evidence connects suspicious document execution, payload delivery, HTTP command and control, credential exposure, reverse proxy activity, privilege escalation, local account manipulation and attempted service persistence. The scenario demonstrates how separate network and endpoint artifacts can be correlated into a coherent incident narrative.

## Evidence and tools

| Source / tool | Purpose |
|---|---|
| Sysmon EVTX / Event Viewer | Process creation, command lines and endpoint context |
| Timeline Explorer / sysmon.csv | Search and correlate process and network artifacts |
| Brim / capture.pcapng | HTTP metadata, destinations and encoded traffic |
| Wireshark | Packet-level validation and destination ports |
| CyberChef | Base64 decoding of captured artifacts |
| VirusTotal | SHA-256 enrichment and tool identification |

## Investigation findings

### 1. Initial access and execution

Sysmon Event ID 1 records WINWORD.EXE opening `free_magicules.doc` from the Downloads directory of `TEMPEST\benimaru` at 17:13:12 on June 20, 2022. Brim shows HTTP retrieval of the document and subsequent HTML and archive requests. This supports a malicious-document delivery chain; the exact exploit is not established by these screenshots.

![malicious document details](screenshots/01-malicious-document-details.webp)

![malicious payload traffic](screenshots/04-malicious-payload-traffic.webp)

### 2. Payload delivery and suspected startup persistence

CyberChef decoded a Base64 PowerShell script designed to download `update.zip` into the user Startup folder, extract its contents and remove the archive. Separate Sysmon command-line telemetry shows hidden PowerShell invoking Certutil to retrieve `first.exe` into Public Downloads and then invoke it. HTTP requests corroborate the download activity. These are distinct observed behaviors; the screenshot does not independently establish the archive contents or successful startup execution.

![payload decoding](screenshots/02-payload-decoding.webp)

![PowerShell and Certutil payload download and execution command](screenshots/03-payload-download-and-execution.webp)

### 3. Command and control

Brim reveals recurring HTTP GET traffic from 192.168.254.107 to `resolvecyber[.]xyz` with a Nim httpclient user agent and encoded query data. Decoding the captured traffic exposes command output, including local Administrators enumeration. This correlates network telemetry with attacker activity rather than relying on domain reputation alone.

![c2 command and control](screenshots/05-c2-command-and-control.webp)

![c2 payload decoding](screenshots/06-c2-payload-decoding.webp)

### 4. Internal reconnaissance and credential exposure

Decoded traffic reveals access to `automation.ps1` on the user desktop, which contains a plaintext password. The password and its encoded source are withheld from the published evidence. Password values in the account-command screenshot are also redacted. Sysmon shows `ch.exe` used as a reverse SOCKS proxy; VirusTotal hash enrichment associates the binary with Chisel. This is a dual-use tunneling tool, and the incident context supports malicious use.

![internal reconnaissance](screenshots/07-internal-reconnaissance.webp)

![reverse socks proxy](screenshots/08-reverse-socks-proxy.webp)

![proxy tool identification](screenshots/09-proxy-tool-identification.webp)

### 5. Privilege escalation and secondary C2

Sysmon records `spf.exe` invoking `C:\ProgramData\final.exe`. Hash enrichment identifies PrintSpoofer64.exe, with 54 of 65 vendors flagging the sample at the time of the screenshot. The tool is associated with abuse of SeImpersonatePrivilege. Wireshark corroborates a transition from HTTP port 80 to 8080 at the C2 destination. The process chain and tool identification support suspected privilege escalation; the supplied screenshots do not independently demonstrate the resulting SYSTEM token. A port change alone does not establish elevated privileges.

![privilege escalation binary](screenshots/10-privilege-escalation-binary.webp)

![privilege escalation tool](screenshots/11-privilege-escalation-tool.webp)

![Secondary HTTP C2 connection on TCP 8080](screenshots/12-secondary-c2-connection.webp)

### 6. Account manipulation and attempted service persistence

Process telemetry records suspicious local account commands associated with `shion` and `shuna`, including account creation attempts and a command consistent with a password change. Process creation records show invocation, not command success; the absence of the add option does not prove failure. A separate group modification command targets `shion`, and decoded enumeration output confirms its membership in the local Administrators group. A service creation command references `TempestUpdate`, configured for automatic startup with `final.exe` as its binary. A later service query references `TempestUpdate2`; successful installation of either service should be confirmed with service and registry events. Security Event IDs 4720 and 4732 are relevant corroboration sources, but their actual records are not included in the screenshots.

![malicious account creation](screenshots/13-malicious-account-creation.webp)

![administrator group modification](screenshots/14-administrator-group-modification.webp)

![administrative persistence](screenshots/15-administrative-persistence.webp)

## Timeline (observed HTTP and endpoint events)

| Time (as displayed, June 20) | Evidence |
|---|---|
| 17:12:56 | Document HTTP request |
| 17:13:12 | Word process creation |
| 17:13:31–17:13:37 | HTML and update.zip requests |
| 17:15:11–17:15:13 | first.exe requests |
| 17:17:36 | ch.exe request |
| 17:20:10 | spf.exe request |
| 17:21:06 | final.exe request |
| 17:27:48 | HTTP C2 on port 8080 |

Timestamps are transcribed from displayed logs; time-zone normalization was not independently verified.

## Indicators of compromise

| Type | Indicator | Context |
|---|---|---|
| Host | TEMPEST / 192.168.254.107 | Affected endpoint |
| Domain | phishteam[.]xyz | Document and payload delivery |
| IP | 167.71.199[.]191 | Delivery and proxy destination |
| Domain | resolvecyber[.]xyz | HTTP C2 |
| IP | 167.71.222[.]162 | C2 destination, TCP 80 and 8080 |
| Files | free_magicules.doc, update.zip, first.exe, ch.exe, spf.exe, final.exe | Investigation artifacts |
| SHA-256 | `8a99353662ccae117d2bb22efd8c43d7169060450be413af763e8ad7522d2451` | Chisel-associated binary |
| SHA-256 | `8524fbc0d73e711e69d60c64f1f1b7bef35c986705880643dd4d5e17779e586d` | PrintSpoofer-associated binary |
| Accounts | shion, shuna | Suspicious local account activity |
| Service | TempestUpdate | Automatic service creation attempt |

## MITRE ATT&CK mapping

| Technique | Evidence |
|---|---|
| T1204.002 – Malicious File | Suspicious Word document execution |
| T1059.001 – PowerShell | Decoded script and process telemetry |
| T1105 – Ingress Tool Transfer | HTTP downloads and Certutil activity |
| T1547.001 – Registry Run Keys / Startup Folder | Startup folder targeted by decoded script |
| T1071.001 – Web Protocols | HTTP C2 |
| T1132.001 – Standard Encoding | Base64-encoded traffic |
| T1069.001 – Local Groups | Administrators enumeration |
| T1552.001 – Credentials in Files | Plaintext credential in automation script |
| T1090 – Proxy | Reverse SOCKS activity |
| T1134.001 – Token Impersonation/Theft | PrintSpoofer identification and suspected token abuse |
| T1136.001 – Local Account | Account creation attempts; group membership corroborates shion account existence |
| T1098.007 – Additional Local or Domain Groups | Administrators membership modification |
| T1543.003 – Windows Service | Automatic service creation attempt |

## Detection and response recommendations

- Isolate the affected endpoint and preserve EVTX, packet captures and relevant disk/memory artifacts.
- Hunt for Office-associated suspicious process chains, encoded PowerShell, Certutil downloads and unexpected Startup folder writes.
- Correlate Sysmon process creation (1), network connections (3), file creation (11) and DNS queries (22) where collected.
- Monitor Security events 4720 and 4732 for unexpected accounts and privileged group membership; review System 7045 and Security 4697 for service installation.
- Block verified malicious infrastructure, hunt for related hashes and investigate unusual outbound HTTP and proxy activity.
- Rotate exposed credentials, investigate account changes, remove unauthorized services and accounts after evidence preservation, and validate recovery or rebuild from trusted media.

## Conclusion and limitations

The lab supports a critical simulated endpoint compromise involving multiple attack stages. Privilege escalation is strongly suspected, but the resulting access token is not independently verified in the published screenshots. The evidence demonstrates cross-source correlation, payload decoding, IOC enrichment and persistence investigation. It does not independently establish data exfiltration, the precise initial exploit, or successful installation of the final service. Recommendations are proposed, not actions performed on a live endpoint.

## Lessons learned

- Correlate process telemetry and packet evidence to establish context and sequence.
- Treat reputation results as enrichment rather than standalone proof of malicious intent.
- Distinguish attempted commands from confirmed changes in system state.
- Protect credentials when publishing forensic evidence.

*Authorized training exercise only. Screenshots are lab evidence; credential-bearing regions are redacted. Indicators are provided for defensive analysis.*
