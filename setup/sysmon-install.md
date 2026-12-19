# Endpoint Telemetry Setup (`ATL-THR-SCOUT01`)

This guide documents the endpoint visibility stack deployed on the Windows 11 Hockey Operations workstation (`ATL-THR-SCOUT01`, IP `192.168.195.134`), combining **Sysmon**, **PowerShell Script Block Logging**, and **Windows Security Logon Auditing**, all forwarded to `ATL-THR-SIEM01` (`192.168.195.135`).

---

## 1. Install Sysmon (SwiftOnSecurity Configuration)

Run all commands from an **elevated PowerShell** prompt (*Run as Administrator*):

1. **Download Sysmon and the SwiftOnSecurity baseline configuration:**
   * Sysmon: [Microsoft Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
   * Config: `sysmonconfig-export.xml` from [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config)

2. **Install Sysmon as a service with the config applied:**
   ```powershell
   .\Sysmon64.exe -accepteula -i .\sysmonconfig-export.xml
   ```

3. **Verify the Sysmon service is running:**
   ```powershell
   Get-Service Sysmon64
   ```

---

## 2. Enable PowerShell Script Block Logging (Event ID `4104`)

Required to capture obfuscated and `-EncodedCommand` PowerShell payloads for custom Rules `100101` and `100103`.

1. Open **Local Group Policy Editor** (`gpedit.msc`).
2. Navigate to:
   `Computer Configuration` → `Administrative Templates` → `Windows Components` → `Windows PowerShell`
3. Enable **Turn on PowerShell Script Block Logging**.
4. Apply the policy:
   ```powershell
   gpupdate /force
   ```

---

## 3. Verify Windows Security Logon Auditing (Event IDs `4625` & `4624`)

Required to capture failed and successful network authentication attempts for custom Rule `100100`.

```powershell
auditpol /get /subcategory:"Logon"
```
Confirm the setting is **`Success and Failure`**.

---

## 4. Configure Wazuh Agent Log Forwarding (`ossec.conf`)

Add the following `<localfile>` blocks inside `C:\Program Files (x86)\ossec-agent\ossec.conf` to forward Sysmon and PowerShell Operational logs alongside the default Windows Security channel:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>

<localfile>
  <location>Microsoft-Windows-PowerShell/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Restart the Wazuh Agent service to apply the changes:
```powershell
Restart-Service -Name WazuhSvc
```

---

## 5. Telemetry Validation

* **Sysmon (`Event ID 1` / `3` / `11`):** Verified via live process creation, network connections, and `%TEMP%` file drops during Attack #1 (`INC-2026-001`).
* **PowerShell (`Event ID 4104`):** Verified via custom Rule `100101` triggering on an encoded `Invoke-WebRequest` download cradle.
* **Security (`Event ID 4625`):** Verified via custom Rule `100100` triggering on 5+ failed SMB logons within 60 seconds during Attack #2 (`INC-2026-002`).
