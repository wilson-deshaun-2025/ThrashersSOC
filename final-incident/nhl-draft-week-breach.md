# Capstone Incident Report: NHL Entry Draft Week Post-Exploitation Simulation

| Field | Details |
| :--- | :--- |
| **Incident ID** | `INC-2026-003` (Capstone) |
| **Date** | `2026-12-20` |
| **Severity** | Critical (Wazuh Rule Levels 10 & 12) |
| **Status** | Contained, Eradicated & Verified |
| **Affected Asset** | `ATL-THR-SCOUT01` (Windows 11 — `192.168.195.134`) |
| **Affected Department** | Hockey Operations / Amateur Scouting |
| **Lead Analyst** | Deshaun Wilson |

---

## Executive Briefing (General Manager & CISO)

**Bottom Line Up Front (BLUF):** During a simulated NHL Entry Draft Week breach scenario on `2026-12-20`, ThrashersSOC detected and contained a multi-stage post-exploitation attempt on Hockey Operations workstation `ATL-THR-SCOUT01` within minutes. No draft boards, prospect evaluations, or trade-scenario files were exfiltrated.

### Business Impact & Risk Assessment
* **What Happened:** An adversary simulation with elevated local privileges attempted two high-impact actions: establishing a backdoor local user account (`svc_draft_sync`) for persistent access and disabling Windows Defender Real-Time Protection via PowerShell.
* **What Worked:** Custom Wazuh SIEM detections fired immediately on both actions—**Rule `100103`** (Level 12) caught the PowerShell tampering command and **Rule `100102`** (Level 10) caught the rogue account creation. In addition, Windows Defender **Tamper Protection** silently blocked the attempt to turn off Real-Time Protection, proving defense-in-depth held even under administrative execution.
* **Current Posture:** The unauthorized account (`svc_draft_sync`) has been permanently removed, endpoint protection was verified active (`RealTimeProtectionEnabled: True`), and `ATL-THR-SCOUT01` is cleared for Draft Week operations.

---

## Incident Timeline

| Timestamp (EST) | Source / Rule ID | Event / Activity |
| :--- | :--- | :--- |
| `2026-12-20 13:31:16.300` | PowerShell Operational (`4104`) / **Custom Rule `100103`** (Lvl 12) | **Defense Evasion Attempt:** `Set-MpPreference -DisableRealtimeMonitoring $true` executed on `ATL-THR-SCOUT01`. Mapped to MITRE ATT&CK `T1562.001`. |
| `2026-12-20 13:31:16.452` | Windows Security (`4720`) / **Custom Rule `100102`** (Lvl 10) | **Persistence Established:** Local account `svc_draft_sync` ("Draft Sync Service") created on `ATL-THR-SCOUT01`. Mapped to MITRE ATT&CK `T1136.001`. |
| `2026-12-20 13:32:00` | Endpoint Telemetry Verification | Analyst confirms Windows Defender Tamper Protection blocked the `Set-MpPreference` override (`RealTimeProtectionEnabled: True`); Event ID `5001` (Rule `100104`) did not fire because endpoint protection remained online. |
| `2026-12-20 13:35:00` | SOC Containment & Eradication | Rogue account `svc_draft_sync` removed via `Remove-LocalUser`; follow-on `Get-LocalUser` query confirms complete eradication. |

---

## Technical Analysis

### 1. Persistence Detection (Rule `100102` — Event ID `4720`)
To maintain quiet access to scouting data ahead of the NHL Entry Draft, the simulated attacker created a benign-sounding service account (`svc_draft_sync`). Because `User Account Management` auditing (`Success`) was enabled on `ATL-THR-SCOUT01`, Windows logged Event ID `4720`, which Wazuh correlated against parent Rule `60109` and escalated via custom **Rule `100102`** (Level 10, `T1136.001`).

### 2. Defense Evasion & Tamper Protection (Rules `100103` & `100104`)
The simulation attempted to blind endpoint antivirus using `Set-MpPreference -DisableRealtimeMonitoring $true`.
* **Rule `100103` (Validated):** PowerShell Script Block Logging (Event ID `4104`) captured the full cmdlet text and immediately triggered custom **Rule `100103`** (Level 12, `T1562.001`).
* **Rule `100104` (Defense-in-Depth Note):** Because Windows Defender **Tamper Protection** was active on `ATL-THR-SCOUT01`, the OS rejected the PowerShell modification and kept Real-Time Protection enabled. As a result, Windows Defender Event ID `5001` (Real-Time Protection Disabled) was prevented from occurring—demonstrating that preventative controls (Tamper Protection) and detective controls (Rule `100103`) worked in tandem.

### Evidence Screenshot

![Capstone Rules 100102 and 100103 Alerts](../screenshots/capstone-rules-100102-100103.png)

---

## Indicators of Compromise (IOCs)

| Type | Indicator | Context |
| :--- | :--- | :--- |
| **Local Account** | `svc_draft_sync` | Unauthorized persistence account disguised as a Draft Sync service |
| **PowerShell Cmdlet** | `Set-MpPreference -DisableRealtimeMonitoring $true` | Attempted impairment of Windows Defender Real-Time Protection |
| **Windows Event ID** | `4720` | A user account was created (Security Log) |
| **PowerShell Event ID** | `4104` | Script Block Logging capture of Defender tampering command |

---

## MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Wazuh Rule ID | Observed Behavior |
| :--- | :--- | :--- | :---: | :--- |
| **Persistence** | `T1136.001` | Create Account: Local Account | `100102` | Created unauthorized local user `svc_draft_sync` on `ATL-THR-SCOUT01` |
| **Defense Evasion** | `T1562.001` | Impair Defenses: Disable or Modify Tools | `100103` | Executed `Set-MpPreference -DisableRealtimeMonitoring $true` via PowerShell |

---

## Containment, Eradication & Strategic Recommendations

### Actions Completed
1. **Eradicated Persistence:** Deleted `svc_draft_sync` from `ATL-THR-SCOUT01` and verified removal via `Get-LocalUser`.
2. **Verified Endpoint Defenses:** Confirmed Windows Defender Real-Time Protection remained `True` throughout the incident.

### Recommendations for Draft Week Readiness
* **Enforce Least Privilege (Remove Local Admin):** Scouting and Hockey Operations staff should operate under standard user accounts, with privileged tasks gated behind Just-In-Time (JIT) elevation or Privileged Access Management (PAM).
* **Lock Down Tamper Protection via Policy:** Centrally enforce Windows Defender Tamper Protection via Intune/GPO so even compromised local administrators cannot disable AV.
* **Automate Active Response:** Pair Rules `100102` and `100103` with Wazuh Active Response scripts to automatically disable newly created unauthorized local accounts and isolate high-value Hockey Operations endpoints during Level 12 alerts.
