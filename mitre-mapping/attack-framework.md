# ThrashersSOC — MITRE ATT&CK Detection Coverage Matrix

This document maps custom Wazuh SIEM detection rules (`detections/thrashers_soc_rules.xml`) and validated endpoint telemetry on `ATL-THR-SCOUT01` to the **MITRE ATT&CK Enterprise Framework**.

---

## Custom Rule Coverage (`100100`–`100104`)

| Tactic | Technique ID | Technique Name | Wazuh Rule ID | Telemetry Source | Severity | Validation Status |
| :--- | :--- | :--- | :---: | :--- | :---: | :--- |
| **Credential Access** | `T1110` | Brute Force | `100100` | Windows Security (`4625` / Rule `60122`) | 10 | **Validated (Attack #2)** |
| **Execution** | `T1059.001` | Command and Scripting Interpreter: PowerShell | `100101` | PowerShell Operational (`4104`) | 12 | **Validated (Attack #1)** |
| **Persistence** | `T1136.001` | Create Account: Local Account | `100102` | Windows Security (`4720` / Rule `60109`) | 10 | **Validated (Capstone)** |
| **Defense Evasion** | `T1562.001` | Impair Defenses: Disable or Modify Tools | `100103` | PowerShell Operational (`4104`) | 12 | **Validated (Capstone)** |
| **Defense Evasion** | `T1562.001` | Impair Defenses: Disable or Modify Tools | `100104` | Windows Defender (`5001`) | 12 | **Prevented by Tamper Protection (Capstone)** |

---

## Validated Attack Telemetry

### Attack #1 — Central Scouting Phishing Simulation (`INC-2026-001`)
Sysmon (SwiftOnSecurity config), PowerShell Script Block Logging, and Wazuh's native Windows rules provided layered coverage across the phishing kill chain on `ATL-THR-SCOUT01`:

| Tactic | Technique ID | Technique Name | Wazuh Rule ID | Observed Activity on `ATL-THR-SCOUT01` |
| :--- | :--- | :--- | :---: | :--- |
| **Initial Access** | `T1566.001` | Phishing: Spearphishing Attachment | *Simulated* | Spoofed `2027_Prospect_Rankings.xlsm` opened by `c.mercer` |
| **Execution** | `T1059.001` | Command and Scripting Interpreter: PowerShell | `100101`, `92057`, `92029` | Encoded child `powershell.exe` spawned; `scouting_update.ps1` executed from `%TEMP%` |
| **Command & Control** | `T1105` | Ingress Tool Transfer | `92213`, Sysmon `3` | Outbound HTTP to `192.168.195.128:8080`; payload dropped in `%TEMP%` |
| **Discovery** | `T1033` | System Owner/User Discovery | `92033` | `whoami.exe` and `hostname.exe` spawned via PowerShell |
| **Discovery** | `T1087.001` | Account Discovery: Local Account | `92031` | `net.exe user` executed to enumerate local accounts |

### Attack #2 — Trade Deadline Credential Stuffing (`INC-2026-002`)
Windows Security Logon Auditing (`Success and Failure`) and custom correlation logic detected the SMB authentication burst against `c.mercer`:

| Tactic | Technique ID | Technique Name | Wazuh Rule ID | Observed Activity on `ATL-THR-SCOUT01` |
| :--- | :--- | :--- | :---: | :--- |
| **Credential Access** | `T1110` | Brute Force | `100100`, `60122` | 7 consecutive failed SMB logons (`Event ID 4625`, `Logon Type 3`) from `192.168.195.128` within 25 seconds; Rule `100100` fired on attempt #5 |
| **Credential Access** | `T1110.004` | Brute Force: Credential Stuffing | `100100`, `60122` | Targeted invalid credential pairs against `c.mercer`; zero follow-on `4624` successful logons confirmed |

### Capstone — NHL Entry Draft Week Post-Exploitation (`INC-2026-003`)
Validated persistence and defense-evasion detections on `ATL-THR-SCOUT01`:

| Tactic | Technique ID | Technique Name | Wazuh Rule ID | Observed Activity on `ATL-THR-SCOUT01` |
| :--- | :--- | :--- | :---: | :--- |
| **Persistence** | `T1136.001` | Create Account: Local Account | `100102` | Unauthorized local account `svc_draft_sync` created (`Event ID 4720`) |
| **Defense Evasion** | `T1562.001` | Impair Defenses: Disable or Modify Tools | `100103` | `Set-MpPreference -DisableRealtimeMonitoring $true` logged via PowerShell (`Event ID 4104`); blocked by Tamper Protection |

---

## Identified Coverage Gaps & Planned Enhancements

* **Brute-Force Followed by Success (`T1110` → `T1078`):** Add a follow-on correlation rule alerting when a successful logon (`Event ID 4624`) occurs from the same source IP immediately after Rule `100100` fires.
* **Lateral Movement (`T1021.001` / `T1021.002`):** Currently monitoring single-host telemetry on `ATL-THR-SCOUT01`; adding a second Windows endpoint or Domain Controller would allow correlation of RDP and SMB lateral movement.
* **Persistence via Scheduled Tasks (`T1053.005`):** Current custom persistence coverage focuses on local account creation (`4720`); planned expansion includes custom rules for Windows Security Event ID `4698` (Scheduled Task Created).
* **DNS Exfiltration (`T1071.004`):** Sysmon Event ID `22` (DNS Query) is logged locally but not yet correlated against custom threat-intel lists in Wazuh.
