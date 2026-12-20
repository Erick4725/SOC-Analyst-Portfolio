# Boogeyman 2 – Malicious Document and Windows Memory Forensics

**Analyst:** Erick Hambardzumyan  
**Platform:** TryHackMe – SOC Level 1 Capstone Challenges  
**Room:** [Boogeyman 2](https://tryhackme.com/room/boogeyman2)  
**Status:** Completed  
**Incident dates:** August 20–21, 2023  
**Classification:** Simulated spearphishing and endpoint compromise | High severity (analyst assessment)

## Executive summary

Investigated a second simulated attack against Quick Logistics LLC, this time targeting a human resources employee through a malicious résumé attachment. Static analysis of the Word document exposed an automatically triggered VBA macro designed to download and execute a disguised JavaScript payload.

Windows memory forensics connected Microsoft Outlook and Word to Windows Script Host and a suspicious executable named `updater.exe`. Network objects recovered from memory associated that executable with repeated connections to an external IP address on TCP port 8080. Additional memory strings revealed a scheduled task command designed to repeatedly launch PowerShell and execute encoded content stored in the current user's registry.

The investigation demonstrates the value of combining email, static malware analysis, process ancestry, memory-resident network evidence and persistence artifacts.

## Evidence and tools

| Artifact / tool | Purpose |
|---|---|
| Supplied phishing email / Thunderbird | Identify the lure, recipient, sender and attachment |
| `Resume_WesleyTaylor.doc` / md5sum | Fingerprint the extracted malicious document |
| oletools / olevba | Inspect VBA macro content and identify suspicious behavior without executing it |
| `WKSTN-2961.raw` / Volatility 3 | Examine a Windows memory image |
| Volatility `windows.pstree` | Establish PID, PPID and process ancestry |
| Volatility `windows.dlllist` | Identify the suspicious executable's loaded image path |
| Volatility `windows.netscan` | Correlate network endpoints with owning processes |
| strings and grep | Recover payload references and persistence-related command strings |

## Investigation findings

### 1. Spearphishing email

The phishing email arrived on August 20, 2023 at 18:19:20 UTC and impersonated a candidate applying for a junior IT analyst position. The attack exploited a normal HR workflow in which staff are expected to open unsolicited application documents.

- Sender: `westaylor23@outlook[.]com`
- Recipient: `maxine.beck@quicklogisticsorg[.]onmicrosoft[.]com`
- Subject: Resume - Application for Junior IT Analyst Role
- Attachment: `Resume_WesleyTaylor.doc`

The message's professional tone and role-specific application provide plausible social engineering context. Its malicious nature is established by the attachment analysis and subsequent memory evidence, rather than by the sender address alone.

![Phishing email and malicious Word attachment](screenshots/01-phishing-email-analysis.webp)

### 2. Document fingerprinting

The attachment was extracted for static inspection and fingerprinted with the Linux `md5sum` utility.

| File | MD5 |
|---|---|
| `Resume_WesleyTaylor.doc` | `52c4384a0b9e248b95804352ebec6c5b` |

The hash provides an exact-file investigation pivot for this sample. MD5 is useful for matching known artifacts but is not collision-resistant; SHA-256 should also be collected in real-world evidence handling. No SHA-256 value is claimed here because it is not shown in the supplied evidence.

![MD5 fingerprint of the malicious document](screenshots/02-malicious-document-hash.webp)

### 3. Static VBA macro analysis

The Word document was inspected using olevba, which identified an OLE document containing a macro in `NewMacros.bas`. The `AutoOpen` entry point is designed to trigger when the document opens if macro execution is permitted.

The macro contains evidence of:

- An outbound HTTPS request to a suspicious file-hosting domain.
- A remote resource named `update.png`, saved locally as `C:\ProgramData\update.js`.
- Invocation of `wscript.exe` to run the downloaded JavaScript.
- Use of XMLHTTP, ADODB.Stream and WScript.Shell objects.

The discrepancy between the remote image extension and local JavaScript extension is a useful indicator of disguised payload delivery. Static inspection establishes intended behavior; the later process tree corroborates script-host execution.

![olevba extraction and suspicious macro behavior](screenshots/03-malicious-macro-analysis.webp)

### 4. Memory forensics and process ancestry

Volatility process-tree output from the Windows memory dump revealed the following suspicious lineage:

```text
OUTLOOK.EXE (PID 1440)
└── WINWORD.EXE (PID 1124)
    ├── WINWORD.EXE (PID 4336)
    └── wscript.exe (PID 4260)
        └── updater.exe (PID 6216)
            └── conhost.exe (PID 4464)
```

The Windows Script Host process had PID 4260 and parent PID 1124. The document macro's reference to WScript is consistent with this process relationship. The executable `updater.exe` appeared one second after WScript started, supporting a linked multi-stage execution chain.

Office applications and Windows Script Host are legitimate software, but this particular ancestry, together with the macro and network indicators, is suspicious.

![Volatility process tree showing Outlook, Word, WScript and updater.exe](screenshots/04-malicious-process-tree.webp)

### 5. Secondary payload identification

Searching strings in the memory image revealed repeated references to the file-hosting domain and two resource names: `update.png` and `update.exe`.

The first resource matches the URL identified in the macro. A separate JavaScript-style URL assignment referenced `update.exe` on the same infrastructure, suggesting a subsequent binary retrieval stage. The process tree provides additional context for the appearance of `updater.exe`.

A URL embedded in memory is not standalone evidence of a successful network download. The selected screenshot contains the reference, while process and network artifacts corroborate later execution activity.

![Payload URLs recovered from memory strings](screenshots/05-secondary-payload-analysis.webp)

### 6. Executable path and process verification

Volatility's loaded-module analysis was used against PID 6216:

```bash
vol -f WKSTN-2961.raw windows.dlllist --pid 6216
```

The output identified the main loaded executable at:

```text
C:\Windows\Tasks\updater.exe
```

An executable in the Windows Tasks directory is unusual and warrants investigation in the context of a suspicious process chain. The path and PID are directly supported by the memory artifact.

![Volatility DLL-list output identifying the updater.exe image path](screenshots/06-malicious-binary-path.webp)

### 7. Command-and-control network evidence

Volatility network-scan output identified multiple TCP connections associated with PID 6216, connecting the suspicious process to a common external endpoint.

| Field | Observed value |
|---|---|
| Local address | `10.10.49.181` |
| Remote endpoint | `128[.]199[.]95[.]189:8080` |
| Owning process | `updater.exe` |
| PID | `6216` |
| Displayed TCP state | CLOSED |

Repeated connection objects appeared between 14:14:13 and 14:16:05 on August 21. Their common process owner, destination and port strengthen the assessment of suspected command-and-control activity.

These are memory-recovered network objects, not a packet capture. They establish the endpoint association but do not independently reveal the application protocol, transmitted contents or a currently established C2 session.

![Volatility network evidence linking updater.exe to the external endpoint](screenshots/07-c2-network-connection.webp)

### 8. Scheduled task and registry-backed persistence

The memory image was searched for scheduled-task-related strings using:

```bash
strings WKSTN-2961.raw | grep "schtasks"
```

A recovered command string described a scheduled task named `Updater`, configured to run daily at 09:00. Its action references hidden PowerShell execution and encoded content stored in a registry value named `debug` beneath:

```text
HKCU\Software\Microsoft\Windows\CurrentVersion
```

The command and accompanying status-like text are consistent with an attempt to establish registry-backed scheduled-task persistence. This approach can reduce reliance on a separate script file for recurring execution.

Memory strings alone do not prove successful task registration, a subsequent task run or the registry value's actual contents. In a real investigation, those findings should be corroborated with Task Scheduler artifacts, registry evidence and relevant event logs.

![Recovered scheduled task and registry-backed persistence strings](screenshots/08-scheduled-task-persistence.webp)

## Incident timeline

| Date and time (as displayed) | Event / evidence |
|---|---|
| Aug 20, 18:19:20 UTC | Phishing email sent |
| Aug 21, 14:09:04 | Outlook process created (PID 1440) |
| Aug 21, 14:12:31 | Word process created (PID 1124) |
| Aug 21, 14:12:47 | WScript process created (PID 4260) |
| Aug 21, 14:12:48 | Updater executable created (PID 6216) |
| Aug 21, 14:14:13–14:16:05 | Multiple network connection objects linking updater.exe to TCP 8080 |
| Time not established | Scheduled-task persistence command recovered from memory |

The memory timestamp time zone was not independently normalized against the email's explicit UTC offset; times are transcribed as displayed. The timeline does not assign an unverified creation time to the scheduled task.

## Indicators of compromise and investigation pivots

| Type | Indicator | Context |
|---|---|---|
| File | `Resume_WesleyTaylor.doc` | Malicious attachment |
| MD5 | `52c4384a0b9e248b95804352ebec6c5b` | Attachment hash |
| Domain | `files.boogeymanisback[.]lol` | Payload-hosting references |
| URL | `hxxps://files.boogeymanisback[.]lol/aa2a9c53cbb80416d3b47d85538d9971/update.png` | Resource referenced by macro |
| URL | `hxxps://files.boogeymanisback[.]lol/aa2a9c53cbb80416d3b47d85538d9971/update.exe` | Secondary binary reference in memory |
| File path | `C:\ProgramData\update.js` | Intended JavaScript destination |
| File path | `C:\Windows\Tasks\updater.exe` | Loaded suspicious executable |
| IP and port | `128[.]199[.]95[.]189:8080` | Suspicious remote endpoint |
| Scheduled task | `Updater` | Persistence-related command |
| Registry value | `HKCU\Software\Microsoft\Windows\CurrentVersion\debug` | Referenced encoded content |

Indicators are drawn from an authorized training dataset. URLs and external IP addresses are defanged in the report.

## MITRE ATT&CK alignment

| Technique | Observed or inferred behavior |
|---|---|
| T1566.001 – Spearphishing Attachment | Malicious résumé delivered via email |
| T1204.002 – Malicious File | User interaction inferred from email and Word execution chain |
| T1059.005 – Visual Basic | VBA macro embedded in the document |
| T1059.007 – JavaScript | JavaScript payload referenced by the macro |
| T1105 – Ingress Tool Transfer | Remote payload retrieval behavior |
| T1036 – Masquerading | Remote PNG filename saved locally as JavaScript |
| T1053.005 – Scheduled Task | Recovered scheduled-task creation command |
| T1059.001 – PowerShell | PowerShell referenced by the task |
| T1112 – Modify Registry | Potential registry-backed persistence; value-writing activity requires corroboration |

The memory evidence establishes suspicious outbound TCP communications, but no specific C2 application-protocol mapping is asserted without packet or equivalent protocol-level evidence.

## Detection and response recommendations

- Inspect external Office attachments for auto-executing macros and restrict execution of macros from untrusted sources.
- Correlate Office child processes such as WScript and PowerShell with suspicious file writes and outbound connections.
- Hunt for newly introduced executables in unusual directories, using path, process ancestry, hash and network context together.
- Investigate repeated outbound connections from newly spawned unsigned or unrecognized binaries.
- Monitor scheduled task creation events, especially suspicious tasks launching hidden or encoded PowerShell.
- Corroborate registry-backed persistence using registry telemetry and task definitions.
- In a real incident, isolate the endpoint, preserve memory and disk evidence, quarantine the attachment, scope additional recipients and investigate related network indicators before remediation.

## Skills demonstrated

- Spearphishing and email triage
- Static malicious document and VBA macro analysis
- File fingerprinting and IOC extraction
- Windows memory forensics using Volatility 3
- Process ancestry, PID and PPID correlation
- Loaded executable path identification
- Memory-resident network connection analysis
- Persistence artifact discovery through memory strings
- Evidence-based incident reconstruction and detection recommendations

## Evidence limitations

The selected screenshots do not include the full cached Outlook attachment path, the complete secondary script, a packet capture, or independent confirmation of task registration. Findings therefore distinguish direct observations from behavioral inference. No data exfiltration, privilege escalation or broader compromise is claimed from these screenshots alone.

## Conclusion

This capstone demonstrates how volatile memory can help reconstruct malicious execution and network activity when disk or event-log evidence is incomplete. The combination of static macro analysis, process relationships, a recovered executable path, network objects and persistence strings supports the assessment of a multi-stage endpoint compromise.

All analysis was performed within the authorized TryHackMe training environment. No live malware execution or real-world incident response is claimed.
