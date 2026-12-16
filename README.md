# ThrashersSOC: NHL Franchise Security Operations Center Lab

A hands-on Security Operations Center (SOC) and incident response home lab built for a simulated NHL expansion franchise—the **Atlanta Thrashers Hockey Club**. This project demonstrates end-to-end blue-team operations: endpoint telemetry engineering, custom Wazuh SIEM detection rules mapped to MITRE ATT&CK, simulated adversary attacks targeting Hockey Operations, and executive-level incident reporting.

---

## Lab Architecture & Assets

Hosted in **VMware Workstation Pro**, the lab simulates an external adversary targeting a Hockey Operations scouting workstation monitored by a centralized SIEM.

| Asset / Hostname | OS / Platform | Role in ThrashersSOC | Key Tooling |
| :--- | :--- | :--- | :--- |
| **`ATL-THR-SIEM01`** | Ubuntu | Centralized SOC SIEM Server | Wazuh v4.14.3 (Manager, Indexer, Dashboard) |
| **`ATL-THR-SCOUT01`** | Windows 11 | Hockey Operations Victim Workstation (`c.mercer`) | Wazuh Agent, Sysmon (SwiftOnSecurity config), PowerShell Script Block Logging (Event ID 4104) |
| **`EXT-ADV-KALI01`** | Kali Linux | External Adversary | Reconnaissance, brute-force, and credential-stuffing tooling |

---

## Custom Detection Engineering

Custom XML rules are maintained in [`detections/thrashers_soc_rules.xml`](detections/thrashers_soc_rules.xml) (Rule IDs `100100`–`100104`) to detect high-priority threats against front-office accounts and endpoints:

| Rule ID | Alert Description | Event Source / ID | Severity | MITRE ATT&CK |
| :--- | :--- | :--- | :---: | :--- |
| **`100100`** | Possible brute-force attack against Hockey Ops account (5+ failures in 60s) | Windows Security (`4625`) | 10 | `T1110` |
| **`100101`** | Suspicious or encoded PowerShell script block execution | PowerShell Operational (`4104`) | 12 | `T1059.001` |
| **`100102`** | Unauthorized local user account creation (persistence) | Windows Security (`4720`) | 10 | `T1136.001` |
| **`100103`** | Windows Defender tampering or exclusion attempt via PowerShell | PowerShell Operational (`4104`) | 12 | `T1562.001` |
| **`100104`** | Windows Defender real-time protection disabled | Windows Defender (`5001`) | 12 | `T1562.001` |

### Live Detection Verification (Rule `100101`)
Validated custom PowerShell detection against `ATL-THR-SCOUT01` using an encoded PowerShell payload (`-EncodedCommand`), confirming real-time ingestion, rule matching, and MITRE ATT&CK tagging in Wazuh:

![Rule 100101 Encoded PowerShell Alert](screenshots/rule-100101-encoded-powershell-alert.png)

---

## Project Roadmap & Incident Simulations

- [x] **Phase 1: Infrastructure & Telemetry** — Deployed Wazuh SIEM, enrolled `ATL-THR-SCOUT01`, configured Sysmon + Event ID `4104` forwarding.
- [x] **Phase 2: Detection Engineering** — Authored and validated custom rules (`100100`–`100104`) in `thrashers_soc_rules.xml`.
- [ ] **Phase 3: Attack #1 — Central Scouting Phishing Simulation** — Investigate spoofed prospect rankings payload (`investigations/scouting-phishing-case-study.md`).
- [ ] **Phase 4: Attack #2 — Trade Deadline Credential Stuffing** — Investigate brute-force attempts and unauthorized logon against `c.mercer` (`investigations/trade-deadline-credential-theft.md`).
- [ ] **Phase 5: MITRE ATT&CK Mapping & Executive Dashboards** — Build custom Wazuh visualizations and complete ATT&CK coverage matrix.
- [ ] **Phase 6: Capstone — Compromise During NHL Entry Draft Week** — Full multi-stage investigation and executive briefing for the GM & CISO (`final-incident/nhl-draft-week-breach.md`).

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
│   └── rule-100101-encoded-powershell-alert.png
└── final-incident/
    └── nhl-draft-week-breach.md
