# The Clean Exit — Windows Digital Forensics & Incident Response

## Overview

This TryHackMe SOC Level 1 investigation examines suspected insider data exfiltration and evidence tampering on a GlobalTech Manufacturing workstation (WKS-07). Using an offline KAPE collection, I investigated removable storage, executable execution, background file transfers, remote access artifacts, sensitive directory navigation, and event log clearing associated with the user `aturner`.

## Tools and artifacts

- Windows Event Viewer — offline EVTX analysis
- Registry Explorer — SOFTWARE, SYSTEM and NTUSER.DAT hive analysis
- ShellBags Explorer — historical directory navigation
- MFTECmd and Timeline Explorer — NTFS USN Journal analysis
- LogFileParser — attempted NTFS transaction log analysis
- KAPE — supplied forensic collection

## Investigation findings

### 1. USB storage identification

The `Microsoft-Windows-Partition/Diagnostic` log contained Event ID 1006 identifying a JMicron Generic storage device with serial number `0123456789ABCDEF`. The selected event was recorded on July 12, 2026 at 6:23:02 PM. This establishes a device-related event, not necessarily the initial connection time.

![USB serial number](screenshots/01-usb-serial-number.webp)

### 2. USB volume label

I examined the offline SOFTWARE hive at `Microsoft\Windows Search\VolumeInfoCache\E:`. The `VolumeLabel` value identified the drive as `PERSONAL_BACKUP`.

![USB volume label](screenshots/02-usb-volume-label-identification.webp)

### 3. Suspicious executable execution

The SYSTEM hive's `ControlSet001\Services\bam\State\UserSettings` records revealed execution of `\Device\HarddiskVolume7\Tools\exfiltool.exe` at `2026-07-12 18:06:54`. BAM provided execution evidence when the available Prefetch artifacts did not reveal the suspicious executable.

![BAM execution evidence](screenshots/03-suspicious-executable-detection.webp)

### 4. BITS exfiltration attempt

Event ID 61 in `Microsoft-Windows-Bits-Client/Operational` recorded a stopped transfer at 6:10:42 PM. The job name `WindowsUpdateCacheSync` resembled routine update activity, but its destination and archive were suspicious.

| Indicator | Value |
|---|---|
| Job name | `WindowsUpdateCacheSync` |
| Destination domain | `evil-external.thm` |
| Target URL | `https://evil-external.thm/upload/FinanceDocs.zip` |
| Archive | `FinanceDocs.zip` |
| Status | `0x80072EE7` (name resolution failure) |

The event supports an attempted transfer, not successful exfiltration.

![BITS transfer evidence](screenshots/04-bits-exfiltration-attempt.webp)

### 5. Remote Desktop destination

The NTUSER.DAT key `Software\Microsoft\Terminal Server Client\Default` contained the `MRU0` value `GTM-JUMP-01`. Its key last-write timestamp was `2026-07-12 18:13:27`. This identifies a recorded RDP destination, but does not independently prove successful authentication or a completed session.

![RDP destination](screenshots/05-rdp-destination-identification.webp)

### 6. Sensitive directory navigation

ShellBags analysis identified the directory `C:\FinanceDocs\Archive\VendorContracts_Q3`. The recorded target last-access timestamp was `2026-07-12 18:09:20`, and the ShellBag registry last-write timestamp was `2026-07-12 18:17:30.594`. This supports historical directory navigation, not proof that individual documents were copied.

![ShellBags evidence](screenshots/06-shellbags-vendor-contracts.webp)

### 7. Network share destination

The NTUSER.DAT key `Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths` contained `url1` with the UNC path `\\192.168.86.172\Staging$` and `url2` with `E:\`. The hidden network share is a potential staging destination. TypedPaths establishes that the path was entered in Explorer, not that a transfer succeeded.

![Network share evidence](screenshots/07-network-share-destination.webp)

### 8. Firewall event log clearing

Filtering the offline System event log for Event ID 104 revealed that `aturner` cleared the `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall` event channel on July 12, 2026 at **6:21:40 PM**. Seven log-clear events were returned by the filter. This evidence establishes event channel clearing rather than deletion of the separate `pfirewall.log` text file.

![Firewall log clearing](screenshots/08-firewall-log-deletion.webp)

## Incident timeline

All times below are as displayed by the forensic tools on July 12, 2026. A common time zone has not been independently verified.

| Time | Observed activity | Evidence |
|---|---|---|
| 18:06:54 | `exfiltool.exe` execution | BAM |
| 18:09:20 | Vendor contracts directory target last-access timestamp | ShellBags |
| 18:10:42 | BITS transfer stopped | Event ID 61 |
| 18:13:27 | RDP destination key last write | NTUSER.DAT |
| 18:17:30 | Vendor contracts ShellBag key last write | ShellBags |
| 18:21:40 | Firewall event channel cleared | Event ID 104 |
| 18:23:02 | USB storage device-related event | Event ID 1006 |

## MITRE ATT&CK mapping

| Technique | Relevance |
|---|---|
| T1197 — BITS Jobs | Observed suspicious background transfer job |
| T1070.001 — Clear Windows Event Logs | Observed firewall event channel clearing |
| T1021.001 — Remote Desktop Protocol | Potential remote access; destination recorded |
| T1052.001 — Exfiltration over USB | Potential avenue; successful copying not established |
| T1074 — Data Staged | Potential staging share; staging not independently confirmed |

## Investigation challenges and lessons learned

- Prefetch did not reveal the suspicious executable, so I pivoted to BAM registry evidence.
- Searching the parsed USN Journal for `pfirewall.log` and filtering Security events for file-access auditing did not identify the requested firewall activity.
- NTFS transaction log parsing encountered dependency, path and parsing issues. I pivoted to System Event ID 104, which directly identified the cleared event channel and timestamp.
- Correlating registry artifacts with event logs helped distinguish recorded activity from unverified assumptions about successful data transfer.

## Conclusion

The evidence is consistent with suspected insider exfiltration activity involving a suspicious executable, an attempted BITS upload, potential removable-media and network-share staging, and subsequent event log clearing. The available screenshots do not establish successful external exfiltration, successful RDP authentication, or actual copying to USB or the network share.

This lab strengthened my skills in offline Windows forensics, registry analysis, event log correlation, execution artifact analysis, timeline reconstruction, and evidence-based incident reporting.

---

*Educational investigation conducted in an authorized TryHackMe lab environment.*
