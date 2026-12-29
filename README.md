

<img width="932" height="243" alt="image" src="https://github.com/user-attachments/assets/87ed17fe-8f7d-4a36-9eff-a794df41ba3b" />



**Practice lab (Cyber Range):** a single-host web application compromise, investigated with KQL in Microsoft Azure

## Table of Contents

- [Overview](#overview)
- [Environment](#environment)
- [Executive Summary](#executive-summary)
- [Attack Timeline](#attack-timeline)
- [Phase 01: Reconnaissance](#phase-01-reconnaissance)
- [Phase 02: Initial Access](#phase-02-initial-access)
- [Phase 03: Credential Access](#phase-03-credential-access)
- [Phase 04: Privilege Escalation](#phase-04-privilege-escalation)
- [Phase 05: Persistence](#phase-05-persistence)
- [Phase 06: Command and Control](#phase-06-command-and-control)
- [Phase 07: Data Exposure](#phase-07-data-exposure)
- [Phase 08: Response and Containment](#phase-08-response-and-containment)
- [MITRE ATT&CK Mapping](#mitre-attck-mapping)
- [Indicators of Compromise](#indicators-of-compromise)
- [Recommendations](#recommendations)
- [Evidence Gaps](#evidence-gaps)

## Overview

| Field | Detail |
| --- | --- |
| Operation | Meridian (Practice) |
| Platform | Azure Log Analytics (KQL) |
| Workspace | `LAW-HuntPractice` |
| Investigation window | 6 February 2026, 02:42:56 to 05:30 UTC |
| Scope | Single Linux web server |
| Attacker IP | `10.1.134.57` |
| Result | 11 of 11 flags solved |

## Environment

| Item | Detail |
| --- | --- |
| Host | `ip-10-1-15-67` (`10.1.15.67`), Ubuntu 22.04 |
| Stack | Apache, PHP, MySQL with patient data |
| Defences | Six-service automated defence suite |
| Tables used | `MeridianAccess_CL`, `MeridianAuth_CL`, `MeridianAudit_CL`, `MeridianSnapshot_CL`, `MeridianDefender_CL` |

> Filter and order on `EventTime_t`. `TimeGenerated` is ingestion time.

## Executive Summary

An attacker scanned the Meridian portal, read sensitive files through `config_viewer.php`, and logged in over SSH as `svc_backup`. They gained root with a SUID shell, and a second backdoor named `health_check` was left running. A patient data export was also flagged.

**The incident was not contained at the end of the evidence.** The defence suite flagged `health_check` and blocked its callbacks, but never removed it.

## Attack Timeline

| Time (UTC) | Event |
| --- | --- |
| 03:47 to 03:55 | Recon with Nmap, curl, WhatWeb and gobuster |
| 04:07:59 | `/etc/passwd` read |
| 04:08:34 | `database.conf` read |
| 04:09:31 | SSH login as `svc_backup` |
| 04:40:15 | `/tmp/rootbash -p` run |
| 04:48 to 05:02 | 73 callback attempts blocked |
| 04:51 | `health_check` process start time |
| 05:05 | `rootbash` removed, `health_check` flagged only |
| 05:30 | `health_check` still running |

---

## Phase 01: Reconnaissance

**Objective:** identify the tools used to map the web server.

```kql
MeridianAccess_CL
| where EventTime_t between (datetime(2026-02-06) .. datetime(2026-02-07))
| project EventTime_t, ClientIp_s, HttpMethod_s, RequestUri_s, StatusCode_s, UserAgent_s 
| where * has "10.1.134.57"
|distinct UserAgent_s
```
<img width="981" height="229" alt="image" src="https://github.com/user-attachments/assets/4305500b-dd81-47be-9888-a73c60084e88" />

**Finding:** Nmap, curl, WhatWeb, then gobuster (18,454 requests).

## Phase 02: Initial Access

**Objective:** find the vulnerable endpoint and what was read through it.

```kql
MeridianAccess_CL
| where EventTime_t between (datetime(2026-02-06) .. datetime(2026-02-07))
| project EventTime_t, ClientIp_s, HttpMethod_s, RequestUri_s, StatusCode_s, UserAgent_s 
| where RequestUri_s contains "config"
| where * has "10.1.134.57"
| order by EventTime_t asc
```
```kql
MeridianAccess_CL
| where EventTime_t between (datetime(2026-02-06) .. datetime(2026-02-07))
| project EventTime_t, ClientIp_s, HttpMethod_s, RequestUri_s, StatusCode_s, UserAgent_s 
| where RequestUri_s contains "config"  and RequestUri_s has "file="
| where * has "10.1.134.57"
| order by EventTime_t asc
```

<img width="986" height="283" alt="image" src="https://github.com/user-attachments/assets/55a35f54-286c-43e3-ac1d-fea80f5acf48" />


<img width="983" height="198" alt="image" src="https://github.com/user-attachments/assets/2f85e6de-2354-472d-b161-f946bbfd5549" />


**Finding:** `config_viewer.php` was requested at 03:52:29, before the wordlist scan. Its `file` parameter later returned `/etc/passwd` (path traversal) and `database.conf`.

## Phase 03: Credential Access

**Objective:** identify the account used over SSH.

```kql
MeridianAuth_CL
|where EventTime_t between (datetime(2026-02-06 04:08:00) .. datetime(2026-02-07))
|project EventTime_t, Hostname_s, ProcessName_s, Pid_s, RawMessage_s, SourceIP
|sort by EventTime_t asc
```

<img width="1232" height="331" alt="image" src="https://github.com/user-attachments/assets/2d7b51b8-d0b8-44b3-90e6-3f49ef40986c" />

**Finding:** `svc_backup` logged in 57 seconds after `database.conf` was read, which points to password reuse.

**Lesson:** keep application credentials in a secrets manager, not plaintext files.

## Phase 04: Privilege Escalation

**Objective:** determine how `svc_backup` became root.

```kql
MeridianAudit_CL
| where EventTime_t between (datetime(2026-02-06 04:08:00) .. datetime(2026-02-07))
```
<img width="993" height="419" alt="image" src="https://github.com/user-attachments/assets/f2d6d24f-9eab-4f1f-9849-bbd7e6ddff3c" />


**Finding:** `/tmp/rootbash -p`, a SUID copy of bash, ran with `euid=0`. The `-p` flag stops bash from dropping the elevated privileges.

## Phase 05: Persistence

**Objective:** find the second backdoor and explain why it survived.

```kql
MeridianSnapshot_CL
|where EventTime_t between (datetime(2026-02-06) .. datetime(2026-02-07))
|project ProcBeaconName_s, ProcBeaconExeLink_s, ProcBeaconUid_s, ProcBeaconPPid_s
```

```kql
MeridianDefender_CL
| where EventCategory_s == "SWEEP"
| project EventTime_t, RawMessage_s
| order by EventTime_t asc
```
<img width="1001" height="259" alt="image" src="https://github.com/user-attachments/assets/a49da9d6-3988-4de0-b44b-bab6bf0e7974" />


**Finding:** `/opt/meridian/scripts/health_check` ran with real UID 1001 and effective UID 0. The sweep reported it as a non-baseline file but had no rule to remove it.

## Phase 06: Command and Control

**Objective:** identify the callback destination and whether blocking it was enough.

```kql
MeridianDefender_CL
|where EventTime_t between (datetime(2026-02-02) .. datetime(2026-02-08))
|where EventCategory_s contains "net"
```

```kql
MeridianDefender_CL
|where EventTime_t between (datetime(2026-02-02) .. datetime(2026-02-08))
|where EventCategory_s contains "net"
| where DestIp_s == "10.1.134.57"
| summarize count() by DestPort_s
| project DestPort_s, count_
```

<img width="985" height="329" alt="image" src="https://github.com/user-attachments/assets/700f8c81-f341-45e8-a06f-2dc4e4bdca8f" />

<img width="1003" height="228" alt="image" src="https://github.com/user-attachments/assets/66713a47-0c25-41de-acbf-ada19e2c4847" />


**Finding:** 73 attempts to `10.1.134.57:43212` were blocked. The block did not stop the backdoor process.

## Phase 07: Data Exposure

**Objective:** determine what kind of data was exported.

```kql
MeridianDefender_CL
|where EventTime_t between (datetime(2026-02-02) .. datetime(2026-02-08))
| where EventCategory_s == "WEB"
| where RawMessage_s has "export"
| project EventTime_t, RawMessage_s
```

<img width="1004" height="246" alt="image" src="https://github.com/user-attachments/assets/810b91f6-5ff8-4fa5-94b5-44e2272a4814" />


**Finding:** a patient data export from the attacker's IP.

**False positive:** the "Full patient table query" alert at 02:58 came 49 minutes before the first confirmed attacker activity.

## Phase 08: Response and Containment

**Objective:** identify what was still live.
```kql
MeridianSnapshot_CL
|where EventTime_t between (datetime(2026-02-06) .. datetime(2026-02-07))
```
<img width="992" height="432" alt="image" src="https://github.com/user-attachments/assets/04678829-85d5-4f69-aea7-cf90627dbc1b" />

**Finding:** `health_check` (PID 267155). Responders still need to preserve evidence, manually kill the process and quarantine the file.

---

## MITRE ATT&CK Mapping

| Tactic | Technique | ID |
| --- | --- | --- |
| Reconnaissance | Active Scanning | T1595 |
| Initial Access | Exploit Public-Facing Application | T1190 |
| Credential Access | Credentials In Files | T1552.001 |
| Initial Access | Valid Accounts | T1078 |
| Privilege Escalation | Setuid and Setgid | T1548.001 |
| Defense Evasion | Match Legitimate Name or Location | T1036.005 |
| Command and Control | Application Layer Protocol (lab mapping, protocol not verified) | T1071 |
| Collection | Data from Information Repositories | T1213 |

## Indicators of Compromise

| Type | Value |
| --- | --- |
| IP address | `10.1.134.57` |
| Callback destination | `10.1.134.57:43212` |
| Account | `svc_backup` |
| File | `/tmp/rootbash` |
| File | `/opt/meridian/scripts/health_check` |
| Request pattern | `config_viewer.php?file=` |

## Recommendations

1. Remove the backdoor, then reset the `svc_backup` and database passwords.
2. Restrict `config_viewer.php` to an allow list of files.
3. Start a privacy review of the patient data export.
4. Move application credentials into a secrets manager.
5. Mount `/tmp` with `nosuid` and alert on unexpected SUID files.
6. Extend automated response to application directories.
7. Restrict outbound connections from the server.

## Evidence Gaps

- How `rootbash` and `health_check` were placed on disk has not been established.
- The export query, record count and time were not reviewed.
- Callback attempts start at 04:48, before the `health_check` start time of 04:51, so the source of the earliest attempts is unconfirmed.
- The case file mentions SQL injection and SSH key backdoors. These findings confirm neither.
