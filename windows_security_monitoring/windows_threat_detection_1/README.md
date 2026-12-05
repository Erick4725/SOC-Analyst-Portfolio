# Windows Threat Detection 1

**Platform:** TryHackMe | **Path:** SOC Level 1 | **Focus:** Windows initial access and endpoint investigation

## Overview

This lab investigates three simulated Windows attack scenarios: Remote Desktop Protocol (RDP) brute force, phishing attachments, and malicious USB activity. I used Windows Event Viewer to analyze Security and Sysmon logs, correlate authentication and process activity, and identify suspicious file, DNS, and registry artifacts.

## Tools and telemetry

- Windows Event Viewer and archived `.evtx` logs
- Windows Security auditing: Event IDs 4625 (failed logon) and 4624 (successful logon)
- Sysmon: Event IDs 1 (process creation), 15 (file stream creation/hash), 22 (DNS query), and 13 (registry value set)
- Windows shortcut properties and MITRE ATT&CK technique mapping

## 1. RDP brute-force investigation

Filtering `RDP-Security.evtx` for Event ID 4625 revealed 1,559 failed logon events out of 1,567 total events. The rapid succession of failures is consistent with automated password guessing. These counts include all failed logon types, not exclusively RDP.

![Failed logon activity](screenshots/01-rdp-brute-force-detection.webp)

Filtering for Event ID 4624 revealed eight successful logon events. One event at 09:51:48 on May 20, 2025 showed source address `203.205.34.107`.

![Successful logon source](screenshots/02-successful-rdp-source-ip.webp)

A separate successful logon at 09:51:45 showed the `Administrator` account, an elevated token, and Logon ID `0x9C3015C0`.

![Administrator logon](screenshots/03-successful-initial-access.webp)

**Assessment:** The authentication pattern supports suspected brute-force compromise in the lab scenario. To independently confirm the RDP session, verify Logon Type 10 and correlate the source IP, account and Logon ID within the relevant event records. The screenshots do not establish the remote attacker's hostname or prove that every failed logon originated from the same IP.

## 2. Phishing attachment investigation

### Malicious shortcut inspection

Inspecting the properties of the `Official Website` shortcut revealed an application target containing a remote HTTP URL on port 8000. This is suspicious for a shortcut presented as a website link. The target field is partially visible, so the full command and download URL are not asserted here.

![Suspicious shortcut target](screenshots/04-malicious-lnk-analysis.webp)

### Archive extraction and file provenance

In `Phishing-Sysmon.evtx`, Sysmon Event ID 15 recorded a `Zone.Identifier` stream for `nice-cat-2.png` under `C:\Users\Administrator\Pictures`. The event identifies `Explorer.EXE`, `ZoneId=3` (Internet zone), and a referrer of `C:\Users\Administrator\Downloads\top-cats.zip`. This provides evidence consistent with extraction from an Internet-origin archive.

![Archive provenance](screenshots/05-phishing-archive-extraction.webp)

### Malware execution

Sysmon Event ID 1 recorded execution of `C:\Users\Administrator\Pictures\best-cat.jpg.exe` at 18:59:06.910 UTC. The double extension disguises an executable as an image.

![Malicious process creation](screenshots/06-phishing-malware-execution.webp)

### DNS activity

Sysmon Event ID 22 recorded a DNS query to `rjj[.]store` at 18:59:15.560 UTC. The executable, Process ID `5484`, and Process GUID match the process creation event. Query status `9003` indicates a name error (NXDOMAIN), so successful communication or command-and-control is not established.

![DNS query correlation](screenshots/07-phishing-malware-dns-query.webp)

**Assessment:** The logs establish execution of a disguised executable and subsequent DNS activity by the same process. The archive provenance event concerns a different extracted file and is contextual evidence, not direct proof of the executable's origin. The shortcut is a separate phishing example.

## 3. USB-based malicious activity

In `USB-Sysmon.evtx`, Sysmon Event ID 13 recorded a registry value modification at 19:34:06.761 UTC by `E:\Open Sandisk 4GB USB.exe` (PID `1108`). The process set a `WinUpdate` value under the user's `Software\Microsoft\Windows\CurrentVersion\Run` key, pointing to `C:\Users\Public\Documents\winupdate.exe`.

![USB-associated registry persistence](screenshots/08-usb-malicious-execution.webp)

**Assessment:** The event demonstrates suspicious activity by a process running from the E: drive and an attempt to establish persistence through a Run key. It does not independently prove physical USB insertion, payload file creation, or subsequent execution of the persisted payload.

## Indicators and artifacts

| Scenario | Indicator | Significance |
|---|---|---|
| RDP | `203.205.34.107` | Source of a successful logon in the lab |
| RDP | `Administrator` | Account observed in successful authentication |
| Phishing | `top-cats.zip` | Archive referenced by file provenance metadata |
| Phishing | `best-cat.jpg.exe` | Disguised executable observed running |
| Phishing | `rjj[.]store` | DNS query from suspicious process |
| USB | `Open Sandisk 4GB USB.exe` | Process responsible for registry modification |
| USB | `C:\Users\Public\Documents\winupdate.exe` | Run key target |
| USB | `WinUpdate` | Suspicious registry value name |

## MITRE ATT&CK mapping

| Technique | ID | Relevance |
|---|---|---|
| Brute Force | T1110 | Repeated failed authentication |
| External Remote Services | T1133 | RDP initial access scenario |
| Valid Accounts | T1078 | Suspected use of compromised credentials |
| Spearphishing Attachment | T1566.001 | Phishing attachment scenario |
| Malicious File | T1204.002 | Execution of disguised executable |
| Double File Extension | T1036.007 | `best-cat.jpg.exe` |
| Replication Through Removable Media | T1091 | USB attack scenario; insertion not independently verified |
| Registry Run Keys / Startup Folder | T1547.001 | `WinUpdate` registry persistence |

## Detection and remediation recommendations

- Alert on bursts of failed remote logons followed by successful authentication from the same source; restrict exposed RDP and enforce MFA through an appropriate remote access gateway.
- Monitor suspicious shortcut targets, double-extension executables, and process execution from user-writable directories.
- Correlate Sysmon process creation and DNS events using Process GUID; investigate suspicious domains without visiting them.
- Monitor Run key changes and executable activity from removable drives; restrict unauthorized USB devices and use application control.
- For a real incident, isolate affected hosts as appropriate, preserve logs and artifacts, investigate persistence, and reset compromised credentials.

## Key takeaways

This lab demonstrates Windows authentication analysis, endpoint telemetry interpretation, process-to-DNS correlation, phishing artifact inspection, and registry persistence detection. It also highlights the importance of distinguishing observed evidence from inferred attacker behavior.

*All findings are from simulated TryHackMe training scenarios. Indicators are presented for educational and defensive analysis only.*
