# Wazuh SIEM Deployment Guide (`ATL-THR-SIEM01`)

This guide documents the deployment and configuration of the centralized **Wazuh v4.14.3** All-in-One SIEM server (Manager, Indexer, and Dashboard) for the ThrashersSOC home lab.

---

## 1. Host Specifications

| Parameter | Configuration |
| :--- | :--- |
| **Hostname** | `ATL-THR-SIEM01` |
| **Operating System** | Ubuntu 24.04 LTS (VMware Workstation Pro) |
| **Resources** | 4 vCPU, 4 GB RAM, 60 GB Virtual Disk |
| **Network Mode** | VMware NAT (`192.168.195.0/24`) |
| **Static / Lab IP** | `192.168.195.135` |
| **Wazuh Version** | `v4.14.3` (All-in-One) |

---

## 2. All-in-One Installation

1. **Update base packages and verify connectivity:**
   ```bash
   sudo apt update && sudo apt upgrade -y
   ```

2. **Download and run the Wazuh v4.14.3 assistant installer:**
   ```bash
   curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
   sudo bash ./wazuh-install.sh -a
   ```
   *Note: The `-a` flag installs the Wazuh Indexer, Wazuh Server (Manager), and Wazuh Dashboard on a single node and outputs the generated `admin` credentials upon completion.*

3. **Verify core services are active:**
   ```bash
   sudo systemctl status wazuh-manager --no-pager
   sudo systemctl status wazuh-indexer --no-pager
   sudo systemctl status wazuh-dashboard --no-pager
   ```

4. **Access the Wazuh Dashboard:**
   Navigate to `[https://[YOUR_IP](https://[YOUR_IP])` in a browser and log in with the generated `admin` credentials.

---

## 3. Agent Verification & Custom Rules Deployment

1. **Verify enrolled agents:**
   ```bash
   sudo /var/ossec/bin/agent_control -l
   ```
   Expected active endpoint:
   * `ID: 003, Name: ATL-THR-SCOUT01, IP: any, Active`

2. **Deploy custom ThrashersSOC detection rules (`100100`–`100104`):**
   Custom rules are stored in `/var/ossec/etc/rules/thrashers_soc_rules.xml` (mirrored in [`detections/thrashers_soc_rules.xml`](../detections/thrashers_soc_rules.xml)). After any rule edit, validate and restart the manager:
   ```bash
   sudo /var/ossec/bin/wazuh-logtest
   sudo systemctl restart wazuh-manager
   ```

---

## 4. Troubleshooting Notes

* **Disk Exhaustion During Initial Build:** The initial Ubuntu VM ran out of disk space during Wazuh Indexer initialization. Rebuilding the VM with a **60 GB** virtual disk resolved the issue and left ample room for indexed telemetry.
* **APT Package Manager Locks:** Resolved background unattended-upgrade locks before running the installer.
* **VMware NAT DNS Resolution:** Configured explicit upstream DNS resolvers (`8.8.8.8` and `8.8.4.4`) to resolve package repository lookup failures inside the VMware NAT subnet.
