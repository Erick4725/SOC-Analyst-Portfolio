# Linux Security Monitoring | SOC Investigation Portfolio

## Overview

A consolidated defensive security investigation based on four TryHackMe SOC Level 1 rooms: Linux Logging for SOC, Linux Threat Detection 1, Linux Threat Detection 2, and Linux Threat Detection 3. The exercises demonstrate authentication analysis, Linux Audit event correlation, process ancestry reconstruction, post-compromise discovery, and persistence investigation.

All evidence was collected in authorized training environments. The rooms represent separate scenarios; their timestamps and accounts are not treated as a single incident timeline.

## Tools and methodology

- Linux authentication logs (`/var/log/auth.log`) and Linux Audit logs (`/var/log/audit/audit.log`).
- `grep` for text filtering and `ausearch` for interpreted audit events, executable names, process IDs, sessions, audit keys and file paths.
- Correlation of `PROCTITLE`, `EXECVE`, `SYSCALL`, `CWD` and `PATH` records using event identifiers, timestamps, PID/PPID and user identities.
- Separation of historical scenario activity from current lab provisioning and administrative activity.

## 1. Linux Logging for SOC

### Authentication and privileged activity

Filtered authentication logs for failed SSH passwords and sudo activity. On August 13, 2025, six visible failed password attempts originated from `10.14.94.82`, targeting `root`, `admin` and `support`. The logs also show `xerxes` being added to the sudo group at 18:04:29 UTC. These are investigation leads; the screenshot does not establish that the failed logins caused the group change.

![Authentication and sudo log analysis](screenshots/01-text-log-analysis.webp)

### Sensitive file access

Queried the audit key `file_thmsecret` using `ausearch -i -k file_thmsecret`. The audit records show rule initialization and a successful read-only open of `/secret.thm` on August 13, 2025 at 18:36:54.574 (displayed audit time). The command was `cat /secret.thm`, with login audit identity `ubuntu`, effective user `root`, PID 1578 and session 30. This illustrates how audit identity can preserve attribution across privilege changes. The evidence does not establish unauthorized access by itself.

![Sensitive file access auditing](screenshots/02-linux-system-log-analysis.webp)

## 2. Linux Threat Detection 1 — Initial access

### SSH credential guessing

Filtered authentication logs for failed SSH events. On August 21, 2025, repeated failures targeted `root` and invalid accounts including `sol`, `roy` and `user`. Example source addresses include `193.46.255.33`, `80.94.95.112` and `80.94.93.233`. Repeated failures across accounts and addresses are consistent with credential guessing. Successful access is not established by this screenshot.

![SSH attack detection](screenshots/03-ssh-attack-detection.webp)

### Service breach and process ancestry

Used `ausearch -i -x whoami` and `ausearch -i --pid 1018` to trace suspicious execution on August 26, 2025 at 20:09:49 (displayed audit time). The working directory was `/opt/trypingme`, and the command executed under `ubuntu`. Audit records show successful execution of `whoami` (PID 1020), spawned by a shell (PID 1018), whose parent was the TryPingMe application (PID 577, identified in the exercise). The shell command includes a ping operation followed by `whoami`, consistent with OS command injection through the service.

```text
TryPingMe (577)
└── /bin/sh (1018)
    └── whoami (1020)
```

![Service breach process analysis](screenshots/04-service-breach-detection.webp)

## 3. Linux Threat Detection 2 — Post-compromise activity

### System discovery

Filtered interpreted audit records for session 170 and selected process titles for memory, filesystem and process enumeration. On September 11, 2025 at 18:29:48, the records show `free -h`, `df -hT`, and process listings sorted by memory and CPU utilization. Earlier full records identify the account as `itsupport`. These commands can be legitimate administrative activity; this evidence demonstrates discovery analysis rather than proving malicious intent.

![System discovery](screenshots/06-linux-system-reconnaissance.webp)

### Suspicious payload launch and network discovery

Examined the supplied scenario audit log using `ausearch` and filtered for `nohup`. On September 11, 2025 at 21:15:20, root session 39 recorded a command intended to probe SSH port 22 across a private address range using netcat. At 21:16:08, the same session recorded `nohup` with `/tmp/.apt/kernupd/kernupd` as its argument. The hidden temporary directory and execution context warrant investigation. The successful `execve` record establishes execution of `nohup`, not successful execution or functionality of the target payload. Some related execution attempts report `ENOENT`. Although the room includes a miner setup scenario, the screenshot alone does not establish cryptomining or successful network connections.

![Suspicious payload execution and network discovery](screenshots/07-linux-suspicious-payload-execution.webp)

## 4. Linux Threat Detection 3 — Persistence

### Systemd service creation

Searched audit events associated with `/etc/systemd`. On September 23, 2025, records show `nano` accessing `/etc/systemd/system/tux.service` and creation of the service file at 17:07:11.421 (displayed audit time). A newly created systemd unit is a persistence candidate; its contents, enablement and execution would need verification. The later `badr.service` download dated December 8, 2026 appears associated with TryHackMe provisioning and is not attributed to the historical scenario.

![Systemd persistence investigation](screenshots/08-linux-persistence-detection.webp)

### Account and SSH key persistence

Filtered authentication logs for `useradd` and `usermod`, then examined audit records for `authorized_keys`. On September 23, 2025, the root SSH authorized keys file was successfully opened with write/create/append flags at 17:08:26.870 by a root shell with audit identity `ubuntu`. The account `koichi` (UID/GID 1002) was created at 17:08:57 UTC and added to the sudo group at 17:09:46 UTC. These events are consistent with potential account-based persistence. The file-open event does not prove that a key was written or used. Later `cloud-init` events are consistent with lab initialization and are excluded from the historical findings.

![Account and SSH key persistence](screenshots/09-linux-account-persistence.webp)

## MITRE ATT&CK mapping

The mappings describe observed or suspected behaviors, not confirmed attacker attribution.

| Technique | ID | Evidence / qualification |
|---|---|---|
| Brute Force | T1110 | Repeated SSH authentication failures; suspected credential guessing |
| Exploit Public-Facing Application | T1190 | Command injection through TryPingMe; public exposure not independently verified |
| Unix Shell | T1059.004 | Shell execution associated with injected command |
| System Information Discovery | T1082 | Memory and filesystem enumeration; intent unconfirmed |
| Process Discovery | T1057 | Process enumeration in session 170 |
| Network Service Discovery | T1046 | Command intended to probe SSH services |
| Systemd Service | T1543.002 | Service file creation; persistence activation unverified |
| Create Account: Local Account | T1136.001 | Creation of `koichi` |
| Account Manipulation: Additional Local or Domain Groups | T1098.007 | Addition to sudo group |
| Account Manipulation: SSH Authorized Keys | T1098.004 | Write-capable open of root authorized keys; actual key insertion unverified |

## Defensive recommendations

- Alert on repeated SSH failures, unusual successful authentication and privileged group changes; correlate with source IP and account history.
- Restrict SSH exposure, enforce appropriate key-based authentication and disable unnecessary direct root login.
- Validate service input and avoid invoking shells with untrusted input; monitor unexpected shell children of application processes.
- Investigate unexpected privileged execution from hidden temporary directories and correlate with network telemetry and file hashes.
- Monitor systemd unit creation, changes to privileged groups and SSH authorized keys; verify changes against approved administration.
- Centralize authentication and audit logs, preserve evidence and distinguish provisioning activity from incident artifacts.

## Key takeaways

This project demonstrates Linux log filtering, audit event interpretation, process tree reconstruction, account activity correlation and persistence triage. A critical lesson is that command execution, file creation and authentication failures must be interpreted in context: they do not automatically prove successful compromise, malicious intent or persistence activation.

## Evidence notes

Eight original screenshots are included. Numbering preserves the existing collection (05 is intentionally unused). Some audit searches show a configuration permission warning but still return records. No challenge flags or answer-box screenshots are included. This is a selected-evidence portfolio write-up, not a complete forensic report or a claim that every attack stage was independently verified.
