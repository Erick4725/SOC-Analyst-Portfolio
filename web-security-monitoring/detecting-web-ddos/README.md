# Detecting Web DDoS — SOC Analyst Investigation

## Overview

This TryHackMe SOC Level 1 lab investigates application-layer denial-of-service activity using web access logs and Splunk Enterprise. Two separate simulated incidents are analyzed: a single-source HTTP flood against `/login` and distributed traffic targeting `/search`.

**Tools:** Linux, Apache-style access logs, Splunk Enterprise, SPL  
**Focus:** Log analysis, traffic anomaly detection, incident triage, availability impact  
**Assessment:** High severity for the distributed scenario, given observed service failures (lab assessment).

## Scenario 1 — Manual web log analysis

### 1. Establish a traffic baseline

```bash
head -n 20 access.log
```

![Baseline HTTP traffic](screenshots/01-baseline-http-traffic.png)

On August 31, 2025, between 01:54:57 and 01:58:29 UTC, the sample shows requests from `192.168.1.5` and `192.168.1.10` to product, blog and support pages. Requests are spaced apart, use browser-like User-Agents and mostly return HTTP 200 or 304, with an occasional 404. This is consistent with ordinary browsing, although a small sample cannot establish a complete baseline.

### 2. Identify suspicious HTTP traffic

![Suspicious HTTP traffic](screenshots/02-suspicious-http-traffic.png)

At 01:59:08 UTC, repeated GET requests to `/login` appear from `203.12.23.195`, using `curl/7.88.1`. Numerous requests share the same second and return HTTP 200.

The abrupt change in frequency, repeated endpoint and scripted client are consistent with a suspected application-layer HTTP flood. The visible sample shows one source, so it supports a suspected DoS rather than establishing DDoS. HTTP 200 responses alone do not demonstrate service disruption. The screenshot does not establish the full request count or attack duration.

## Scenario 2 — Distributed denial-of-service investigation in Splunk

### 3. Identify the targeted endpoint

```spl
index="main"
| stats count by uri
| sort - count
```

![Targeted URI analysis](screenshots/03-targeted-uri-analysis.png)

Splunk returned 2,528 events, of which 2,068 targeted `/search` (81.8%). The endpoint received substantially more requests than other resources, making it the primary investigation target.

### 4. Analyze source IP addresses

```spl
index="main" uri="/search"
| stats count by clientip
| sort - count
```

![Attacking IP analysis](screenshots/04-attacking-ip-analysis.png)

The results show 60 distinct source rows. Examples include:

| Source IP | Requests |
|---|---:|
| 203.0.113.7 | 50 |
| 203.0.113.37 | 48 |
| 203.0.113.41 | 45 |
| 203.0.113.43 | 45 |
| 203.0.113.40 | 44 |

The distribution indicates that the abnormal traffic is not concentrated in a single source.

### 5. Quantify distributed sources

```spl
index="main" uri="/search" clientip="203.0.113.*"
| stats dc(clientip) as unique_source_ips
```

![Distributed source count](screenshots/05-botnet-size-analysis.png)

The query identifies 60 unique source IPs in the suspected cluster. All 2,068 `/search` events matched this range in the lab. The addresses belong to TEST-NET-3, reserved for documentation; they are simulated indicators, not real-world threat intelligence. Distinct IP addresses do not independently prove 60 compromised devices or a botnet.

### 6. Investigate User-Agents

```spl
index="main" uri="/search"
| stats count by useragent
| sort - count
```

![User-Agent analysis](screenshots/06-user-agent-analysis.png)

The query returned 18 distinct User-Agent rows. Examples:

| User-Agent | Requests |
|---|---:|
| Java/1.8.0_181 | 135 |
| python-requests/2.25.1 | 130 |
| CustomAgent/1.0 | 129 |
| curl | 129 |
| curl/7.68.0 | 128 |
| Go-http-client/1.1 | 122 |
| ApacheBench/2.3 | 116 |

These clients are consistent with automated HTTP activity when correlated with request volume and timing. User-Agent strings can be spoofed and are not proof of malicious intent on their own.

### 7. Analyze request frequency

```spl
index="main" uri="/search"
| timechart span=1s count
```

![DDoS request frequency](screenshots/07-ddos-traffic-spike.png)

The chart displays ten one-second buckets from September 3, 2025, 13:12:22 through 13:12:31 (Splunk display time). The 2,068 requests imply an average of approximately 206.8 requests per second across those buckets. The chart indicates sustained high-volume traffic rather than a single isolated burst.

**Query limitation:** Splunk displays a warning that the all-time search with one-second buckets would produce too many rows. For reproducibility, restrict the time picker to the incident window and rerun the query. The exact peak rate was not captured, and the chart does not establish the full duration of service degradation.

### 8. Assess service availability impact

```spl
index="main" status=503 clientip="10.*"
| sort 0 _time
| table _time clientip uri status
| head 10
```

![Service availability impact](screenshots/08-service-availability.png)

The search matched 160 HTTP 503 events from internal client addresses. The earliest displayed event occurred at 13:13:02 on September 3, 2025. Affected resources include `/contact`, `/blog`, `/support`, `/images/logo.png`, `/static/css/style.css` and `/`.

The failures follow the observed high-volume request window and support an availability-impact assessment. The query displays only the first ten matching events; 160 is the event count, not the number of unique affected users. Server resource metrics would be needed to establish the precise exhaustion mechanism and confirm causation.

## Incident timeline

| Scenario | Date and time | Observation |
|---|---|---|
| Manual logs | Aug 31, 01:54:57–01:58:29 UTC | Baseline-like browsing |
| Manual logs | Aug 31, 01:59:08 UTC | Repeated single-source GET requests to `/login` |
| Splunk | Sep 3, 13:12:22–13:12:31 | Distributed high-volume `/search` traffic |
| Splunk | Sep 3, 13:13:02 | Earliest matching internal-client HTTP 503 event |

The scenarios are separate datasets. Splunk timestamps are shown as displayed; its timezone was not independently verified.

## Indicators and detection signals

| Indicator | Context |
|---|---|
| `203.12.23.195` | Single-source lab traffic |
| `203.0.113.0/24` | Simulated distributed source range |
| `/login` | Scenario 1 targeted endpoint |
| `/search` | Scenario 2 targeted endpoint |
| Repeated requests within one second | Abnormal request frequency |
| Scripted HTTP User-Agents | Supporting automation signal |
| HTTP 503 | Service availability degradation signal |

## MITRE ATT&CK mapping

| Tactic | Technique | Rationale |
|---|---|---|
| Impact (TA0040) | [T1499 — Endpoint Denial of Service](https://attack.mitre.org/techniques/T1499/) | Suspected application availability attack |
| Impact (TA0040) | [T1499.003 — Application Exhaustion Flood](https://attack.mitre.org/techniques/T1499/003/) | High-volume requests against specific web application endpoints |

The sub-technique is a behavioral mapping; the exact resource exhaustion mechanism is not confirmed. Network-layer saturation is not established by the evidence.

## Detection and response recommendations

- Monitor request rates by endpoint and distinct source count in short time windows; establish thresholds from normal traffic rather than using a universal fixed limit.
- Correlate request spikes with HTTP 5xx rates, latency, CPU, memory and application worker utilization.
- Configure endpoint-aware rate limiting, WAF rules and upstream DDoS protection; avoid relying exclusively on IP or User-Agent blocking.
- Preserve access logs, SIEM results and server metrics; escalate to incident response and infrastructure teams when availability is affected.
- Validate recovery using request rates, error rates and legitimate-client success rates.

These are recommended actions, not mitigation measures executed during the lab.

## Conclusion

The first scenario demonstrates detection of a suspected single-source HTTP flood through manual access log inspection. The second demonstrates a distributed application-layer flood pattern: 2,068 requests targeting `/search`, 60 distinct simulated source IPs, automated-client indicators and subsequent HTTP 503 responses. Together, the evidence supports a high-priority availability incident investigation while leaving the exact infrastructure bottleneck and attacker attribution unconfirmed.

## Skills demonstrated

- Linux web access log inspection and baseline comparison
- Splunk SPL aggregation, filtering, distinct counts and time-series analysis
- DoS versus DDoS classification
- Source and endpoint analysis, incident timeline construction and impact assessment
- MITRE ATT&CK mapping and defensive recommendations

## Lab reference

TryHackMe — Detecting Web DDoS, SOC Level 1 learning path. All findings are from an authorized simulated training environment.
