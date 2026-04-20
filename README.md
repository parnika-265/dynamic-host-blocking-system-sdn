# Dynamic Host Blocking System using SDN (POX + Mininet)

## 📌 Project Overview

This project demonstrates a **Dynamic Host Blocking System** using **Software Defined Networking (SDN)**.
It uses a **POX controller** and **Mininet emulator** to monitor network traffic and automatically block suspicious hosts based on their behavior.

---

## 🎯 Objective

* Detect abnormal traffic from hosts
* Dynamically block malicious hosts using OpenFlow rules
* Demonstrate centralized network control using SDN

---

## 🏗️ Architecture

Topology used:

```
        h1
         |
         |
         s1 -------- Controller (POX)
         |
         |
        h2
         |
        h3
```

* 3 Hosts: `h1`, `h2`, `h3`
* 1 Switch: `s1`
* 1 Controller: POX

---

## ⚙️ Technologies Used

* **Mininet** – Network simulation
* **POX Controller** – SDN controller
* **OpenFlow Protocol** – Communication between switch and controller
* **Python** – Controller logic

---

## 🚀 How It Works

1. Switch sends unknown packets to controller (**PacketIn**)
2. Controller:

   * Learns MAC addresses (like a switch)
   * Counts packets from each source IP
3. If packet count exceeds threshold:

   * Host is marked **suspicious**
   * Controller installs a **flow rule to block it**
4. Otherwise:

   * Traffic is forwarded normally

---

## 🔐 Blocking Logic

* Threshold: `10 packets`
* Suspicious Host: `10.0.0.3 (h3)`
* Action: Drop packets using OpenFlow rule

---

## 📜 Flow Rule Used

```python
msg = of.ofp_flow_mod()
msg.match.dl_type = 0x0800   # IPv4
msg.match.nw_src = src_ip
msg.priority = 100
connection.send(msg)
```

👉 This rule blocks traffic from the suspicious host.

---

## ▶️ How to Run

### Step 1: Start POX Controller

```bash
cd ~/dynamic-host-blocking-sdn/pox
python3 pox.py log.level --DEBUG openflow.of_01 ext.dynamic_block_pox
```

---

### Step 2: Start Mininet

Open a new terminal:

```bash
cd ~/dynamic-host-blocking-sdn
sudo mn -c
sudo mn --custom topology/topo.py --topo dynamicblocktopo --mac --switch ovsk --controller remote
```

---

### Step 3: Test Network

```bash
pingall
```

---

### Step 4: Trigger Blocking

```bash
h3 ping -c 15 h1
```

👉 After threshold:

* h3 will be blocked
* Other hosts continue working normally

---

## 🧪 Expected Output

* Initial: All hosts communicate successfully
* After threshold:

  * Suspicious host → ❌ blocked
  * Normal hosts → ✅ working

---

## 📊 Demonstration Tools

Optional tools for analysis:

* **Wireshark** – Packet capture
* **iperf** – Traffic generation

---

## 🔍 Key Concepts

* SDN (Software Defined Networking)
* Control Plane vs Data Plane
* OpenFlow Protocol
* PacketIn Event Handling
* Flow Rules (Match–Action)

---

## 📈 Possible Improvements

* Automatic detection of suspicious hosts
* Machine learning-based anomaly detection
* Web dashboard for monitoring
* Multi-switch topology

---

## 📌 Summary

This project shows how SDN enables:

* Centralized control
* Real-time monitoring
* Dynamic security enforcement

---

## ⭐ Conclusion

The system successfully demonstrates how **SDN can be used to build intelligent and adaptive network security mechanisms** by dynamically detecting and blocking malicious hosts.
