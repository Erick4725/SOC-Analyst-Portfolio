# Threat Analysis Tools – Cyber Threat Intelligence Investigations

**Platform:** TryHackMe | **Learning path:** SOC Level 1  
**Analyst:** Erick Hambardzumyan

## Overview

This portfolio entry combines three training investigations: File and Hash Threat Intel, IP and Domain Threat Intel (Challenge), and Invite Only. The objective was to enrich indicators, interpret sandbox reports, investigate file relationships, and validate campaign intelligence. Each investigation is treated separately; the evidence does not establish that all samples belong to one campaign.

## Tools

| Tool | Purpose |
|---|---|
| TryDetectThis | File reputation, metadata and YARA findings |
| Hybrid Analysis | Sandbox process and network telemetry |
| Censys | Host and exposed-service intelligence |
| NsLookup.io | DNS record enrichment |
| VirusTotal / offline lab interface | File relationships, detections and community intelligence |
| Check Point Research | Published campaign intelligence |

## 1. File and Hash Threat Intel

### File reputation and classification

I reviewed the SHA256 report for `bl0gger.exe`, a 245,760-byte Win32 executable. The report showed 14 malicious and 2 suspicious detections, a `trojan.graftor/flystudio` classification, and a `Graftor_BlackMoon` YARA match. These are reputation and classification signals rather than proof of every possible capability.

![File reputation and YARA evidence](screenshots/01-trydetectthis-CTI-analysis.webp)

### Sandbox behavioral analysis

I examined a Hybrid Analysis process tree showing a parent sample, a child executable, `regsvr32.exe` invoking an OCX file, and Windows Error Reporting processes. The report also contained DNS activity. Process relationships provide useful investigative pivots; the screenshot alone does not establish that this sandbox sample has the same hash as the preceding file report or that every DNS destination is malicious.

![Sandbox process tree](screenshots/02-blogger-hybrid-analysis-process-tree.webp)

## 2. IP and Domain Threat Intel – Challenge

### IP enrichment

I examined `35.188.105.97` in Censys. The recorded host profile showed Canonical Linux, Google network ownership, forward DNS names and 11 services, including SSH, SMTP and HTTP/HTTPS. This is historical infrastructure context, not proof of malicious ownership or compromise.

![Censys host intelligence](screenshots/03-censys-domain-to-ip.webp)

### DNS correlation

I reviewed the A record for `raytracingengine[.]com`, which resolved to `35.188.105.97` in the captured lookup. This correlated the domain with the investigated IP at the time of observation. Shared hosting and changing DNS records limit attribution based on this relationship alone.

![DNS A record](screenshots/04-dns-records.webp)

## 3. Invite Only

### Execution-parent investigation

I reviewed the flagged sample's execution-parent relationships. The report listed a PowerShell artifact named `361GJX7J` and `installer.exe`, in chronological order, with detection ratios of 15/62 and 24/72. These relationships provided hashes for further investigation; they do not independently prove a single continuous execution chain.

![Execution parents](screenshots/05-malware-execution-parents.webp)

### Dropped-file analysis

I pivoted to the second parent hash in VirusTotal and examined its dropped-file relationships. The visible flagged entries included a long executable filename (truncated in the interface), `syshelpers.exe` (50/68), `nat1.vbs` (10/60), and `runsys.vbs` (3/62). Detection ratios are captured observations and may change over time. The truncated filename is not reconstructed here.

![Dropped files](screenshots/06-malicious-dropped-files.webp)

### Intelligence lead and source validation

A community comment in the offline analysis interface identified a second-stage downloader (RnrLoader), referenced AsyncRAT, and linked a Check Point Research publication. I treated the anonymous comment as a lead rather than authoritative attribution.

![Community intelligence lead](screenshots/08-threat-intelligence-report.webp)

I then reviewed the published report, **From Trust to Threat: Hijacked Discord Invites Used for Multi-Stage Malware Delivery** (June 12, 2025). Its key findings corroborated the campaign-level use of AsyncRAT, ClickFix social engineering, hijacked Discord invitations, and ChromeKatz for browser-cookie theft. The report also described a customized Skuld Stealer and abuse of trusted cloud services. This supports campaign context, but does not independently prove the family of every file related to the flagged IP.

![Published campaign findings](screenshots/07-malware-family-identification.webp)

Source identified in the lab: [Check Point Research – From Trust to Threat](https://research.checkpoint.com/2025/from-trust-to-threat-hijacked-discord-invites-used-for-multi-stage-malware-delivery/).

## MITRE ATT&CK mapping

The following mappings describe behaviors reported in the campaign intelligence, not independently observed execution on an endpoint during this lab.

| Technique | Campaign context |
|---|---|
| T1204 – User Execution | ClickFix social engineering |
| T1027 – Obfuscated Files or Information | Reported multi-stage evasive delivery context; candidate mapping requiring further artifact validation |
| T1555.003 – Credentials from Web Browsers | Browser credential access context; cookie theft is more specifically T1539 |
| T1539 – Steal Web Session Cookie | Reported ChromeKatz cookie theft |

## Defensive recommendations

- Correlate file hashes and process relationships with endpoint telemetry before escalating.
- Investigate suspicious script execution and unexpected registration of OCX components in context.
- Enrich domains and IP addresses using multiple sources and timestamp observations.
- Educate users about fake verification prompts and hijacked invitation links.
- Investigate suspected browser session theft and revoke affected sessions when compromise is confirmed.
- Validate community intelligence against original research before making attribution decisions.

## Skills demonstrated

File and hash enrichment, YARA interpretation, sandbox report analysis, process-tree investigation, DNS and IP correlation, dropped-file analysis, intelligence pivoting, source validation, and evidence-based reporting.

## Scope and limitations

This is an educational investigation based on captured lab evidence and existing intelligence reports, not a live incident response engagement. No malware binaries are included. The screenshots do not establish a complete infection timeline or independent confirmation of every campaign indicator. Public intelligence and detection ratios may change.
