# Boogeyman 1 – Phishing, Endpoint Compromise and Data Exfiltration

**Analyst:** Erick Hambardzumyan  
**Platform:** TryHackMe – SOC Level 1 Capstone Challenges  
**Room:** [Boogeyman 1](https://tryhackme.com/room/boogeyman1)  
**Status:** Completed  
**Incident date:** January 13, 2023  
**Severity:** Critical (analyst assessment within a simulated incident)

## Executive summary

Investigated a simulated compromise of a Quick Logistics LLC workstation by correlating a phishing email, a malicious Windows shortcut, PowerShell logs and captured network traffic. The evidence links an invoice-themed phishing lure to hidden PowerShell execution, HTTP command-and-control (C2), host enumeration, access to Windows Sticky Notes and the exfiltration of a password database through DNS.

Analysis of captured command output revealed a master password. The recovered KeePass database contained simulated financial account information, demonstrating the potential impact of credential exposure and data theft.

## Evidence and tools

| Artifact / tool | Purpose |
|---|---|
| `dump.eml` / Thunderbird | Inspect the phishing message and email headers |
| LNK parser | Examine shortcut target, command-line arguments and icon metadata |
| `powershell.evtx` / evtx2json | Convert Windows PowerShell event records into searchable JSON |
| jq and grep | Extract script-block content, identify indicators and correlate activity |
| `capture.pcapng` / Wireshark | Inspect HTTP exchanges and correlate network and endpoint evidence |
| CyberChef | Decode numeric representations of captured command output |
| KeePass | Examine the recovered password database in the lab |

## Investigation findings

### 1. Phishing email analysis

The initial email impersonated a collections officer and used an invoice payment reminder to persuade the recipient to open an encrypted attachment. The message supplied the archive password directly, a technique that can impede some automated attachment inspection.

- Sender display name: Arthur Griffin
- Sender domain: `bpakcaging[.]xyz`
- Targeted user: Julianne Westcott
- Subject: Collection for Quick Logistics LLC - Jan 2023
- Attachment: `Invoice.zip`

The sender domain resembles the organization referenced in the email signature but uses a different spelling. Thunderbird also blocked remote content in the message. The password-protected attachment and impersonation indicate a suspicious delivery mechanism; neither the password protection nor the remote-content warning alone proves maliciousness.

![Invoice-themed phishing email in Thunderbird](screenshots/01-phishing-email-analysis.webp)

### 2. Malicious shortcut and hidden PowerShell execution

Static analysis of the attachment revealed `Invoice_20230103.lnk`, a Windows shortcut disguised as an invoice. Its metadata identified PowerShell as the target, hidden-window execution and a Base64-encoded command. The shortcut referenced an Excel icon, helping it resemble a legitimate spreadsheet.

The email's DKIM signature also contained the signing domain `elasticemail[.]com`, suggesting use of a third-party email delivery service. A DKIM signing domain different from the visible From domain does not by itself establish phishing or a failed authentication check.

![Parsed shortcut and email header evidence](screenshots/02-malicious-lnk-analysis.webp)

### 3. PowerShell log analysis and indicator extraction

The PowerShell event data was examined in JSON format using jq. A recursive search for domain-like strings produced candidate infrastructure, executable names and application-related strings. The results were deduplicated, then evaluated in the context of the script blocks and network capture.

Relevant candidates included:

- `cdn.bpakcaging[.]xyz`
- `files.bpakcaging[.]xyz`
- `line.bpakcaging[.]xyz`
- `Seatbelt.exe`, `sq3.exe` and `plum.sqlite`

A domain-pattern search is a discovery step, not confirmation of maliciousness: it also returns filenames, namespaces and legitimate domains. The separate endpoint and network evidence provides context for the attacker infrastructure.

![Candidate domains and filenames extracted from PowerShell JSON](screenshots/03-malicious-lnk-powershell-json-analysis.webp)

### 4. Host enumeration

PowerShell script-block evidence on workstation `QL-WKSTN-5693` showed invocation of `Seatbelt.exe` with its user-focused enumeration option. Seatbelt is a dual-use host reconnaissance tool that can collect security and configuration information.

Its appearance in the post-compromise activity supports the assessment that the attacker was gathering information about the compromised user's environment. The screenshot records the command, not the full enumeration results.

![Seatbelt invocation in the PowerShell logs](screenshots/04-enumeration-tool-detection.webp)

### 5. Credential discovery through Windows Sticky Notes

Chronologically sorted PowerShell script blocks showed retrieval of `sq3.exe` from the file-hosting domain. Subsequent commands targeted the Windows Sticky Notes application data directory and queried the `NOTE` table in the `plum.sqlite` database.

The observed commands demonstrate an attempt to retrieve locally stored note contents. Subsequent network decoding revealed a note labeled **Master Password**, corroborating sensitive-data exposure. The credential itself is deliberately not reproduced.

![PowerShell evidence of SQLite tool usage against Sticky Notes](screenshots/05-sq3-execution-analysis.webp)

### 6. DNS-based data exfiltration

Additional PowerShell evidence identified a KeePass database named `protected_data.kdbx` in the user's Documents directory. Script blocks contained file-byte reads, hexadecimal conversion, splitting of the encoded data and DNS lookups directed at an external IP address.

This behavior indicates a DNS-based exfiltration mechanism, with file content represented in query names associated with `bpakcaging[.]xyz`. The destination recorded in the script was `167[.]71[.]211[.]113`.

The combination of sensitive file access and encoded data in DNS queries is a stronger detection signal than the use of DNS or hexadecimal encoding in isolation.

![PowerShell evidence showing file access and DNS exfiltration preparation](screenshots/06-data-exfiltration-and-encoding.webp)

### 7. HTTP payload delivery and C2 correlation

Wireshark's Follow HTTP Stream feature was used on TCP stream 109 to examine a request for `/update` from `files.bpakcaging[.]xyz`. The HTTP response returned a PowerShell script that matched the C2-related code found in the endpoint logs.

The script referenced `cdn.bpakcaging[.]xyz` on TCP port 8080 and contained recurring HTTP requests, dynamic command execution and transmission of command output as space-separated numeric byte values.

- Payload server: `files.bpakcaging[.]xyz`
- Observed request path: `/update`
- C2 destination referenced by the script: `cdn.bpakcaging[.]xyz:8080`
- HTTP response: `200 OK`

The captured response is direct evidence of payload delivery. The C2 destination and behavior are corroborated by the script content; this stream alone does not show every subsequent C2 exchange.

![HTTP payload response and C2 script recovered from stream 109](screenshots/07-payload-server-and-c2-script-analysis.webp)

### 8. Decoding captured output and recovering sensitive data

CyberChef's **From Decimal** operation, configured with a space delimiter, converted numeric command output into readable text. The decoded content contained Sticky Notes data, including a note labeled Master Password and the user's filesystem path.

The recovered `protected_data.kdbx` database was subsequently opened in KeePass. Inspection revealed a simulated Quick Logistics LLC financial account entry containing account-number, security-code and expiration fields.

Together, these findings demonstrate credential exposure and the potential compromise of sensitive financial information. The supplied screenshots establish decoded command output and successful inspection of the recovered database; they do not independently display the complete DNS packet extraction and file reconstruction process.

![Decoded Sticky Notes command output with credential and encoded input redacted](screenshots/08-sticky-notes-password-recovery.webp)

![Recovered KeePass financial entry with primary field values redacted](screenshots/09-sensitive-data-recovery.webp)

> Publication note: Screenshots 08 and 09 are the supplied redacted training-lab evidence. The master password, encoded input, account number and security code are obscured. A faint simulated expiration date remains visible in the background of screenshot 09; cover it before publication if complete field redaction is desired. No password, account number or security code is reproduced in the report text.

## Attack-chain reconstruction

| Stage | Observed evidence |
|---|---|
| Initial access | Invoice-themed phishing message and encrypted ZIP attachment |
| Execution | LNK metadata targeting hidden PowerShell with encoded arguments |
| Payload delivery | HTTP response containing a PowerShell script |
| Command and control | Script references recurring HTTP exchanges and command output |
| Discovery | Seatbelt invocation on the affected workstation |
| Collection | SQLite query targeting Windows Sticky Notes and access to a KeePass database |
| Exfiltration | Hex-encoded file content and DNS lookup commands |
| Impact | Recovered master credential and simulated financial account data |

Stages are arranged by investigative interpretation; exact ordering and timestamps for all endpoint events are not established by the selected screenshots.

## Indicators of compromise and investigation pivots

| Type | Indicator | Context |
|---|---|---|
| Workstation | `QL-WKSTN-5693` | Affected endpoint |
| User | `j.westcott` | Affected user profile |
| Domain | `bpakcaging[.]xyz` | Phishing sender and DNS-related infrastructure |
| Domain | `files.bpakcaging[.]xyz` | Payload hosting |
| Domain | `cdn.bpakcaging[.]xyz` | C2 script destination |
| Domain-like string | `line.bpakcaging[.]xyz` | Candidate extracted from logs; not independently confirmed as a fixed hostname |
| IP address | `167[.]71[.]211[.]113` | DNS destination specified in file-transfer script |
| TCP port | `8080` | C2 destination referenced in script |
| Filename | `Invoice_20230103.lnk` | Malicious invoice-themed shortcut |
| Filename | `Seatbelt.exe` | Host enumeration |
| Filename | `sq3.exe` | SQLite database access |
| Filename | `protected_data.kdbx` | Targeted password database |

Indicators are from the simulated dataset. Network indicators are defanged in the report and should be validated against organizational telemetry before use in production.

## MITRE ATT&CK alignment

| Technique | Relevant behavior |
|---|---|
| T1566.001 – Spearphishing Attachment | Invoice-themed email with an archived shortcut |
| T1204.002 – Malicious File | User execution inferred from the shortcut and subsequent activity |
| T1059.001 – PowerShell | PowerShell script and command execution |
| T1105 – Ingress Tool Transfer | Downloads of secondary scripts and tools |
| T1087 – Account Discovery | User-focused enumeration (potential mapping based on observed tool use) |
| T1552.001 – Credentials In Files | Sensitive password stored in note data |
| T1071.001 – Web Protocols | HTTP-based command and control |
| T1048.003 – Exfiltration Over Unencrypted Non-C2 Protocol | Hex-encoded file data sent through DNS lookups |

The mappings describe observed or strongly suggested behavior, not independently verified detection coverage.

## Detection and response recommendations

- Monitor email gateways for archive attachments containing executable shortcuts, particularly when an external sender provides an archive password.
- Correlate suspicious LNK-triggered PowerShell activity with script-block logging, process ancestry and outbound network connections.
- Investigate unexpected host reconnaissance utilities and SQLite access to application data, using user and process context to reduce false positives.
- Alert on recurring HTTP requests to rare domains and unusually long or repetitive hexadecimal DNS labels.
- In a real incident, isolate the affected endpoint, preserve original evidence and identify related hosts or recipients.
- Revoke exposed credentials, assess financial-data impact and coordinate with the incident response and relevant business teams.
- Validate the extent of exfiltration using complete network evidence before declaring a final breach scope.

## Skills demonstrated

- Phishing triage and email-header analysis
- Static LNK artifact analysis
- Windows PowerShell event-log and JSON analysis
- Command-line filtering and indicator extraction with jq
- Endpoint reconnaissance and credential-access investigation
- HTTP stream analysis and C2 correlation
- DNS exfiltration investigation
- Encoded data interpretation and password database recovery
- Evidence-based incident reporting and detection recommendations

## Conclusion

This capstone demonstrates a complete investigative workflow across email, endpoint and network evidence. It highlights the importance of correlating suspicious script activity with packet captures, distinguishing observed artifacts from inference and recognizing the business impact of compromised credentials.

All analysis was conducted within the authorized TryHackMe training environment.
