# ThrashersSOC: NHL Franchise Security Operations Center Lab

A hands-on Security Operations Center (SOC) and incident response home lab built for a simulated NHL expansion franchise—the **Atlanta Thrashers Hockey Club**. This project demonstrates end-to-end blue-team operations: endpoint telemetry engineering, custom Wazuh SIEM detection rules mapped to MITRE ATT&CK, simulated adversary attacks targeting Hockey Operations, and executive-level incident reporting.

---

## Lab Architecture & Assets

Hosted in **VMware Workstation Pro**, the lab simulates an external adversary targeting a Hockey Operations scouting workstation monitored by a centralized SIEM.

| Asset / Hostname | OS / Platform | Role in ThrashersSOC | Key Tooling |
| :--- | :--- | :--- | :--- |
| **`ATL-THR-SIEM01`** | Ubuntu | Centralized SOC SIEM Server | Wazuh v4.14.3 (Manager, Indexer, Dashboard) |
| **`ATL-THR-SCOUT01`** | Windows 11 | Hockey Operations Victim Workstation (`c.mercer`) | Wazuh Agent, Sysmon (SwiftOnSecurity config), PowerShell Script Block Logging (Event ID `4104`) |
| **`EXT-ADV-KALI01`** | Kali Linux | External Adversary | Reconnaissance, staging, and controlled credential-stuffing simulation |

---

## Custom Detection Engineering

Custom XML rules are maintained in [`detections/thrashers_soc_rules.xml`](detections/thrashers_soc_rules.xml) (Rule IDs `100100`–`100104`) and mapped in [`mitre-mapping/attack-framework.md`](mitre-mapping/attack-framework.md):

| Rule ID | Alert Description | Event Source / ID | Severity | MITRE ATT&CK | Status |
| :--- | :--- | :--- | :---: | :--- | :--- |
| **`100100`** | Possible brute-force attack against Hockey Ops account (5+ failures in 60s) | Windows Security (`4625`) | 10 | `T1110` | **Validated (Attack #2)** |
| **`100101`** | Suspicious or encoded PowerShell script block execution | PowerShell Operational (`4104`) | 12 | `T1059.001` | **Validated (Attack #1)** |
| **`100102`** | Unauthorized local user account creation (persistence) | Windows Security (`4720`) | 10 | `T1136.001` | **Validated (Capstone)** |
| **`100103`** | Windows Defender tampering or exclusion attempt via PowerShell | PowerShell Operational (`4104`) | 12 | `T1562.001` | **Validated (Capstone)** |
| **`100104`** | Windows Defender real-time protection disabled | Windows Defender (`5001`) | 12 | `T1562.001` | **Blocked by Tamper Protection** |

### Executive SOC Dashboard
Custom Wazuh overview tracking top triggered rules, MITRE ATT&CK technique distribution, and alert severity timelines across `ATL-THR-SCOUT01`:

![ThrashersSOC Executive Overview Dashboard](screenshots/executive-soc-dashboard.png)

---

### Live Detection Verification
Validated custom PowerShell (`100101`) and brute-force (`100100`) detections against `ATL-THR-SCOUT01`, confirming real-time ingestion, correlation, and MITRE ATT&CK tagging in Wazuh:

![Rule 100101 Encoded PowerShell Alert](screenshots/rule-100101-encoded-powershell-alert.png)

---

## Project Roadmap & Incident Simulations

- [x] **Phase 1: Infrastructure & Telemetry** — Deployed Wazuh SIEM, enrolled `ATL-THR-SCOUT01`, configured Sysmon + Event ID `4104` forwarding ([`setup/wazuh-install.md`](setup/wazuh-install.md), [`setup/sysmon-install.md`](setup/sysmon-install.md)).
- [x] **Phase 2: Detection Engineering** — Authored and validated custom rules (`100100`–`100104`) in [`detections/thrashers_soc_rules.xml`](detections/thrashers_soc_rules.xml).
- [x] **Phase 3: Attack #1 — Central Scouting Phishing Simulation** — Investigated spoofed prospect rankings payload and validated Rule `100101` ([`investigations/scouting-phishing-case-study.md`](investigations/scouting-phishing-case-study.md)).
- [x] **Phase 4: Attack #2 — Trade Deadline Credential Stuffing** — Investigated SMB brute-force attempts against `c.mercer`, validated Rule `100100`, and confirmed zero unauthorized logons ([`investigations/trade-deadline-credential-theft.md`](investigations/trade-deadline-credential-theft.md)).
- [x] **Phase 5: MITRE ATT&CK Mapping & Executive Dashboards** — Published ATT&CK coverage matrix ([`mitre-mapping/attack-framework.md`](mitre-mapping/attack-framework.md)) and custom Wazuh executive dashboard.
- [x] **Phase 6: Capstone — Compromise During NHL Entry Draft Week** — Executed post-exploitation simulation, validated Rules `100102` and `100103`, and delivered executive briefing for the GM & CISO ([`final-incident/nhl-draft-week-breach.md`](final-incident/nhl-draft-week-breach.md)).

---

## Repository Structure

```text
ThrashersSOC/
├── README.md
├── detections/
│   └── thrashers_soc_rules.xml
├── setup/
│   ├── wazuh-install.md
│   └── sysmon-install.md
├── investigations/
│   ├── scouting-phishing-case-study.md
│   └── trade-deadline-credential-theft.md
├── mitre-mapping/
│   └── attack-framework.md
├── screenshots/
│   ├── rule-100101-encoded-powershell-alert.png
│   ├── attack1-rule-100101-alert.png
│   ├── attack1-sysmon-telemetry.png
│   ├── attack2-rule-100100-alert.png
│   ├── attack2-4625-sequence.png
│   ├── executive-soc-dashboard.png
│   └── capstone-rules-100102-100103.png
└── final-incident/
    └── nhl-draft-week-breach.md
```
