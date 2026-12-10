# Threat Analysis Tools

## Overview

This TryHackMe SOC Level 1 lab documents two threat intelligence investigations covering file hashes, malware behavior, DNS records, IP enrichment and exposed services. The objective was to extract actionable intelligence from suspicious artifacts and distinguish observed evidence from analyst inference.

## Tools Used

- TryDetectThis 2.0 — file reputation and YARA detections
- Hybrid Analysis — sandbox report and process-tree analysis
- NsLookup.io — DNS enrichment
- Censys — host and service exposure analysis

## Investigation 1 — File and Hash Threat Intel

### File reputation and classification

Reviewed the threat intelligence report for `bl0gger.exe`, a 32-bit Windows executable (PE32). The report returned 14 malicious and 2 suspicious detections, with 48 undetected and 6 timed-out results. The reported classification was `trojan.graftor/flystudio`, and the `Graftor_BlackMoon` YARA rule matched the sample.

| Artifact | Finding |
|---|---|
| Filename | `bl0gger.exe` |
| SHA-256 | `2672b6688d7b32a90f9153d2ff607d6801e6cbde61f509ed36d0450745998d58` |
| File type | Win32 EXE / PE32 |
| Size | 245,760 bytes |
| YARA match | `Graftor_BlackMoon` |
| Assessment | Malicious according to the lab report |

![File reputation and YARA detections](screenshots/01-file-hash-analysis.webp)

### Sandbox behavior analysis

Reviewed a Hybrid Analysis report showing five analyzed processes. The process tree included `regsvr32.exe`, which was invoked to register an OCX file silently, and two instances of `werfault.exe`. The report also displayed DNS requests and associated network metadata.

The use of `regsvr32.exe` in this context warrants investigation for possible abuse of a legitimate Windows utility (MITRE ATT&CK T1218.010). Its presence alone does not establish malicious execution. Likewise, DNS requests do not independently establish command-and-control activity.

![Sandbox process tree and network activity](screenshots/02-sandbox-process-analysis.webp)

The sandbox screenshot does not display a sample hash, so its association with the preceding file report cannot be independently verified from the supplied evidence alone.

## Investigation 2 — IP and Domain Threat Intel (Task 6: Challenge)

### Domain enrichment

The challenge provided `raytracingengine[.]com` as a malicious domain associated with a simulated incident. DNS enrichment showed an IPv4 A record pointing to `35.188.105[.]97`, with geolocation in the United States.

![DNS resolution and geolocation](screenshots/03-dns-domain-resolution.webp)

### IP enrichment and service exposure

Reviewed the Censys host record for the resolved IP. The historical record, dated June 1, 2026, identified Google Cloud infrastructure, Canonical Linux and 11 observed services, including SSH, SMTP and multiple HTTP services.

| Attribute | Finding |
|---|---|
| Domain | `raytracingengine[.]com` |
| IPv4 | `35.188.105[.]97` |
| Hosting provider | Google Cloud / Google LLC |
| Geolocation | United States |
| Operating system | Canonical Linux |
| Observed services | 11 |

![Censys host enrichment and exposed services](screenshots/04-censys-host-enrichment.webp)

These findings characterize infrastructure associated with the lab indicator. Shared hosting, exposed services and associated DNS names do not independently establish malicious ownership or C2 activity. Historical records should be revalidated before operational use.

## SOC Analyst Recommendations

- Search endpoint telemetry for the reported file hash and suspicious process activity.
- Correlate DNS, proxy and firewall logs with the lab indicators and relevant incident time window.
- Validate suspicious process ancestry and command lines before assigning an ATT&CK technique.
- Escalate corroborated findings to incident response; validate historical indicators before blocking to avoid affecting unrelated infrastructure.

## Skills Demonstrated

- File hash and malware reputation analysis
- YARA detection interpretation
- Sandbox report and process-tree analysis
- DNS and IP indicator enrichment
- Cloud infrastructure and service exposure analysis
- Evidence-based threat intelligence reporting

## Conclusion

The investigations demonstrate how file reputation, behavioral evidence and infrastructure metadata can support SOC triage. The two exercises are documented separately within this module; the evidence does not establish a connection between the malware sample and the domain challenge.

*Educational lab evidence from TryHackMe and associated threat intelligence reports. No direct interaction with the suspicious infrastructure or independent malware execution is claimed.*
