# Incident Report: Trade Deadline Credential Stuffing Simulation

| Field | Details |
| :--- | :--- |
| **Incident ID** | `INC-2026-002` |
| **Date** | `2026-12-19` |
| **Severity** | High (Wazuh Rule Level 10) |
| **Status** | Contained & Remediated |
| **Affected Asset** | `ATL-THR-SCOUT01` (Windows 11 — `192.168.195.134`) |
| **Affected User** | `c.mercer` (Chris Mercer, Director of Amateur Scouting) |
| **Source Infrastructure** | `EXT-ADV-KALI01` (`192.168.195.128`) |
| **Lead Analyst** | Deshaun Wilson |

---

## Executive Summary

On `2026-12-19`, ahead of the simulated NHL Trade Deadline window, the ThrashersSOC Wazuh SIEM detected a rapid burst of failed network authentication attempts targeting Director of Amateur Scouting Chris Mercer (`c.mercer`) on Hockey Operations workstation `ATL-THR-SCOUT01`. Custom detection rule **`100100`** triggered a **Level 10** brute-force alert after five failed SMB logon attempts occurred within 60 seconds from a single external source (`192.168.195.128`).

Follow-on investigation of Windows Security logs confirmed **zero successful logons** (Event ID `4624`) from the offending IP address. The Hockey Operations account was not compromised, no trade-target intelligence was accessed, and the exposed SMB attack surface (TCP `445`) was immediately closed at the host firewall.

---

## Incident Timeline

*Note: Source execution timestamps reflect the controlled simulation run on `EXT-ADV-KALI01`; SIEM timestamps reflect when `ATL-THR-SIEM01` ingested and correlated the queued batch from the `ATL-THR-SCOUT01` agent.*

| Timestamp (EST) | Source / Rule ID | Event / Activity |
| :--- | :--- | :--- |
| `17:43:33` – `17:43:58` | Adversary Simulation (`EXT-ADV-KALI01`) | Seven consecutive failed SMB authentication attempts (`smbclient` against `//192.168.195.134/IPC$`) targeting `c.mercer`; all rejected with `NT_STATUS_LOGON_FAILURE`. |
| `17:50:30.698` – `17:50:30.810` | Windows Security (`4625`) / **Rule `60122`** (Lvl 5) | Wazuh ingests the first four failed network logons (`Logon Type 3`) for `c.mercer` from `192.168.195.128`. |
| `17:50:30.856` | Windows Security (`4625`) / **Custom Rule `100100`** (Lvl 10) | **Threshold breached:** Custom correlation rule fires on the 5th failure within 60 seconds, mapped to MITRE ATT&CK `T1110`. |
| `17:50:30.904` – `17:50:30.951` | Windows Security (`4625`) / **Rule `60122`** (Lvl 5) | Remaining two failed network logons (attempts 6 and 7) ingested and logged. |
| `17:52:00` | SOC Investigation | Analyst queries Wazuh alerts for Windows Event ID `4624` from `192.168.195.128`; zero successful logons confirmed. |
| `17:53:00` | SOC Containment | Inbound SMB firewall rule (`ThrashersSOC-Lab-SMB-Inbound`) removed on `ATL-THR-SCOUT01`, blocking TCP `445`. |

---

## Technical Analysis

### 1. Detection Engineering Validation (Rule `100100`)
Custom rule `100100` in `/var/ossec/etc/rules/thrashers_soc_rules.xml` is designed to correlate built-in Wazuh Rule `60122` (*Logon Failure - Unknown user or bad password*, Windows Event ID `4625`) when `frequency="5"` is reached within `timeframe="60"` seconds for the same `win.eventdata.targetUserName`.

During the simulation, `ATL-THR-SCOUT01` logged all 7 failures locally under Windows Security auditing (`Logon: Success and Failure`). Upon ingestion, Rule `100100` fired cleanly on the exact 5th event (`17:50:30.856` EST) with the following observed fields:
* **`rule.id`:** `100100` (Severity Level `10`)
* **`rule.mitre.id`:** `T1110` (Brute Force)
* **`data.win.eventdata.targetUserName`:** `c.mercer`
* **`data.win.eventdata.ipAddress`:** `192.168.195.128`
* **`data.win.eventdata.logonType`:** `3` (Network / SMB)

### 2. Compromise Assessment (Event ID `4624`)
To rule out credential stuffing success after the alert fired, `alerts.json` on `ATL-THR-SIEM01` was queried for Windows Event ID `4624` (Successful Logon) associated with `192.168.195.128`. The query returned zero results, confirming that no valid session was established.

### 3. Root Cause Analysis
The authentication surface was reachable because TCP port `445` (SMB) was listening on `ATL-THR-SCOUT01` and permitted through the host firewall for the isolated lab simulation (`ThrashersSOC-Lab-SMB-Inbound`). In a production Hockey Operations environment, exposing SMB directly to untrusted or external network segments creates an unnecessary brute-force and lateral-movement vector.

### Evidence Screenshots

![Wazuh Rule 100100 Brute Force Alert](../screenshots/attack2-rule-100100-alert.png)
![Windows Event ID 4625 Failure Sequence](../screenshots/attack2-4625-sequence.png)

---

## Indicators of Compromise (IOCs)

| Type | Indicator | Context |
| :--- | :--- | :--- |
| **IPv4 Address** | `192.168.195.128` | Source of failed SMB authentication burst (`EXT-ADV-KALI01`) |
| **Target Account** | `c.mercer` | Hockey Operations account targeted during credential stuffing |
| **Network Port / Protocol** | `TCP/445` (SMB) | Authentication surface targeted (`Logon Type 3`) |
| **Windows Event ID** | `4625` | Account failed to log on (`NT_STATUS_LOGON_FAILURE`) |

---

## MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Observed Behavior |
| :--- | :--- | :--- | :--- |
| **Credential Access** | `T1110` | Brute Force | Seven consecutive failed SMB logon attempts against `c.mercer` within 25 seconds |
| **Credential Access** | `T1110.004` | Brute Force: Credential Stuffing | Simulated reuse of invalid credential pairs against a high-value Hockey Operations account |

---

## Containment, Eradication & Recommendations

### Containment & Verification
1. **Closed Attack Surface:** Removed the inbound SMB firewall rule (`ThrashersSOC-Lab-SMB-Inbound`) on `ATL-THR-SCOUT01` and verified TCP `445` is no longer exposed.
2. **Account Verification:** Confirmed `c.mercer` remained intact with zero unauthorized `4624` sessions from `192.168.195.128`.

### Preventative Recommendations
* **Block External SMB:** Enforce strict perimeter and host-based firewall policies blocking inbound TCP `445` from untrusted or external subnets.
* **Enforce Account Lockout Policy:** Configure a balanced Windows account lockout threshold (e.g., 5–10 failed attempts within 15 minutes) to automatically throttle credential stuffing.
* **Require MFA:** Enforce phishing-resistant Multi-Factor Authentication (MFA) for all Hockey Operations, scouting, and front-office accounts ahead of high-profile events like the NHL Trade Deadline.
* **Alerting Expansion:** Pair Rule `100100` with a follow-on correlation rule alerting on a successful logon (`4624`) immediately following a brute-force burst from the same source IP.
