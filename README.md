# Erick Hambardzumyan | SOC Analyst Portfolio

## About Me

I am a cybersecurity-focused professional with CompTIA Security+ and Network+ certifications, a cybersecurity minor, and operations management experience in the transportation and behavioral healthcare industries.

I am building hands-on experience in security operations, threat detection, alert triage, and incident response through authorized cybersecurity labs. My goal is to obtain a SOC Analyst or Security Analyst position.

This portfolio showcases evidence-based investigations, network security monitoring, custom detection rule development, Windows digital forensics, Linux endpoint monitoring, static malware analysis, SIEM-based threat investigation, cyber threat intelligence, and actionable incident response recommendations.

**Portfolio:** 18 completed portfolio write-ups, including four Windows Security Monitoring investigations, one dedicated DFIR investigation, one combined Linux Security Monitoring project, two Malware Concepts for SOC investigations, and one combined Threat Analysis Tools project covering three rooms.

## Security Investigations and Detection Engineering

| Investigation / Lab | Key Skills | Status |
|---|---|---|
| [The Greenholt Phish](phishing-analysis/greenholt-phish/README.md) | Email header analysis, SPF analysis, file signature verification, hashing, threat intelligence | Completed |
| [Snapped Phish-ing Line](phishing-analysis/snapped-phishing-line/README.md) | HTML analysis, phishing infrastructure investigation, credential exposure assessment, static PHP analysis | Completed |
| [Wireshark: Traffic Analysis](wireshark-traffic-analysis/README.md) | PCAP analysis, display filters, TCP/IP protocol inspection, suspicious traffic identification | Completed |
| [Data Exfiltration Detection](data-exfiltration-detection/README.md) | Splunk SPL, Wireshark packet analysis, DNS tunneling detection, FTP/HTTP/ICMP payload analysis, cross-source evidence correlation | Completed |
| [Man-in-the-Middle Detection](mitm-attack-detection/README.md) | ARP spoofing, DNS spoofing, TLS and HTTP analysis, plaintext credential exposure, cross-protocol evidence correlation | Completed |
| [Snort – Network Intrusion Detection and Rule Development](snort/README.md) | Network IDS monitoring, offline PCAP analysis, custom Snort signatures, IP header and TCP flag detection, UDP same-IP detection, rule isolation and alert validation | Completed |
| [Detecting Web Attacks](detecting-web-attacks/README.md) | Directory fuzzing, brute-force detection, SQL injection, CyberChef URL decoding, HTTP log and PCAP correlation | Completed |
| [Detecting Web Shells](detecting-web-shells/README.md) | Apache access log analysis, suspicious PHP upload detection, command execution indicators, PHP source analysis | Completed |
| [Detecting Web DDoS](detecting-web-ddos/README.md) | HTTP flood detection, Splunk SPL, source IP and User-Agent analysis, request-rate visualization, HTTP 503 impact assessment | Completed |

## Windows Security Monitoring

| Investigation / Lab | Key Skills | Status |
|---|---|---|
| [Windows Logging for SOC](windows-security-monitoring/windows-logging-for-soc/README.md) | Windows Security logs, Sysmon, authentication and account changes, PowerShell history, process and network correlation | Completed |
| [Windows Threat Detection 1](windows-security-monitoring/windows-threat-detection-1/README.md) | RDP brute-force investigation, phishing attachment and shortcut analysis, malicious USB activity, file provenance and registry artifacts | Completed |
| [Windows Threat Detection 2](windows-security-monitoring/windows-threat-detection-2/README.md) | Security software discovery, local data staging, suspected exfiltration, DNS analysis, Certutil abuse and ingress tool transfer | Completed |
| [Windows Threat Detection 3](windows-security-monitoring/windows-threat-detection-3/README.md) | Suspected C2 activity, process ancestry, Windows services, scheduled tasks, Startup folders, registry Run keys and post-reboot analysis | Completed |

## Linux Security Monitoring

| Investigation / Lab | Key Skills | Status |
|---|---|---|
| [Linux Security Monitoring](linux-security-monitoring/README.md) | Linux authentication and audit logs, SSH attack detection, command injection, process ancestry, system and network discovery, suspicious payload execution, systemd and account persistence | Completed |

## Malware Concepts for SOC

| Investigation / Lab | Key Skills | Status |
|---|---|---|
| [Shadow Trace](malware-concepts-for-soc/shadow-trace/README.md) | PEStudio, PE metadata, SHA-256 hashing, imported DLL and embedded string analysis, suspicious browser downloads, JavaScript URL deobfuscation, IOC extraction | Completed |
| [Investigating with Splunk](malware-concepts-for-soc/investigating-with-splunk/README.md) | Splunk SPL, backdoor account creation detection, Sysmon registry correlation, WMI execution indicators, PowerShell log analysis, Base64 and UTF-16LE decoding | Completed |

## Threat Analysis Tools

| Investigation / Lab | Key Skills | Status |
|---|---|---|
| [Threat Analysis Tools – File and Hash Threat Intel, IP and Domain Threat Intel, and Invite Only](Threat-Analysis-Tools/README.md) | TryDetectThis, Hybrid Analysis, Censys, NsLookup.io, VirusTotal, YARA match interpretation, sandbox process trees, DNS and IP enrichment, execution parents, dropped-file analysis, campaign intelligence and source corroboration | Completed |

## Digital Forensics and Incident Response (DFIR)

| Investigation / Lab | Key Skills | Status |
|---|---|---|
| [The Clean Exit](the-clean-exit/README.md) | Insider threat investigation, KAPE artifact analysis, USB device identification, BAM execution artifacts, BITS transfer investigation, RDP history, ShellBags, network share artifacts and event log clearing detection | Completed |

## Certifications and Education

- CompTIA Security+
- CompTIA Network+
- Google Cybersecurity Professional Certificate
- Cybersecurity Minor

### In Progress

- CompTIA CySA+
- TryHackMe SOC Level 1 learning path

## Technical Skills

- **Security operations:** Splunk Enterprise, SPL searches and filtering, security alert triage, incident investigation, incident response methodology
- **Phishing analysis:** Email headers, sender authentication, social engineering, HTML attachment analysis
- **Static artifact analysis:** File type identification, MD5 and SHA-256 hashing, PHP source code analysis
- **Threat intelligence:** VirusTotal, AbuseIPDB, ThreatBook, TryDetectThis, Hybrid Analysis, Censys, NsLookup.io, IOC enrichment, file relationship analysis, YARA match interpretation, and published threat report corroboration
- **Network traffic analysis:** Wireshark, PCAP analysis, display filters, TCP stream inspection, DNS, FTP, HTTP, and ICMP analysis
- **MITM detection:** ARP gateway impersonation, forged DNS responses, suspected SSL stripping, plaintext credential exposure, cross-protocol evidence correlation
- **Data exfiltration detection:** Anomalous DNS query identification, outbound traffic analysis, suspicious payload inspection, SIEM and packet evidence correlation
- **Intrusion detection and detection engineering:** Snort NIDS, live traffic monitoring, offline PCAP inspection, custom signature development, IP identification fields, TCP flags, UDP same-IP matching, rule isolation and alert statistics interpretation
- **Web attack detection:** Directory fuzzing, brute-force authentication, SQL injection, URL decoding, HTTP log and packet correlation
- **Web shell detection:** Apache access logs, suspicious file uploads, PHP command execution indicators, host evidence correlation
- **DoS/DDoS detection:** HTTP flood analysis, Splunk aggregation and timecharts, source IP and User-Agent analysis, service availability assessment
- **Windows endpoint monitoring:** Windows Event Viewer, archived EVTX logs, Sysmon, Security auditing, event filtering, process ancestry and event correlation
- **Windows threat investigation:** RDP authentication analysis, account changes, suspicious attachments, USB artifacts, PowerShell history, security software discovery, data staging and suspected exfiltration
- **Persistence and C2 detection:** Suspicious DNS queries, Windows service installation, scheduled tasks, Startup folders, registry Run keys and post-reboot execution analysis
- **Digital forensics and incident response:** KAPE-collected artifacts, Registry Explorer, ShellBags Explorer, MFTECmd, Timeline Explorer, NTFS USN Journal analysis, USB serial numbers and volume labels, BAM execution timestamps, RDP history, typed network paths, BITS transfer events and Windows event log clearing detection
- **Linux endpoint monitoring:** Linux authentication logs, auditd, ausearch, grep, audit session and process correlation, sensitive file access auditing, SSH attack detection, suspicious command execution, systemd service creation, account changes and authorized_keys activity
- **Malware analysis:** PEStudio, PE metadata, imported libraries, embedded strings, static capability assessment, CyberChef decimal and Base64 decoding, UTF-16LE decoding, suspicious download and PowerShell analysis
- **Systems and networking:** Windows and Linux fundamentals, TCP/IP networking
- **Frameworks:** MITRE ATT&CK

## Investigation Methodology

Depending on the project, investigations and detection labs document:

1. Incident or lab overview and investigation objectives
2. Tools, techniques, and supporting evidence
3. Artifact analysis, forensic timeline reconstruction, threat intelligence enrichment, or detection rule development and validation
4. Indicators of compromise (IOCs), where supported by evidence
5. MITRE ATT&CK mapping, where supported by evidence
6. Findings, alert counts, severity and verdict where applicable, and investigation limitations
7. Recommended containment, remediation, further investigation, or detection tuning, where applicable
8. Lessons learned

## Contact

- [LinkedIn](https://www.linkedin.com/in/erick-hambardzumyan-0a0495293/)
- [TryHackMe](https://tryhackme.com/p/erick5315)

## Disclaimer

All investigations and detection labs were conducted in authorized cybersecurity training environments for educational and professional development purposes. Reports distinguish confirmed findings and signature matches from confirmed malicious activity, potential impacts, and recommended actions. Sensitive credentials and challenge flags should be redacted before public publication, and malicious indicators are defanged where applicable.

This portfolio demonstrates my analytical process and technical skills. It is not intended to provide challenge answer keys or flags.
