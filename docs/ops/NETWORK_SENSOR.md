# Network sensor (Network Security domain)

Suricata listens on the Ubuntu VM's network card and reports to SENTINEL through `sentinel-suricata-collector`.

| Piece | What it does |
|---|---|
| `sudo bash tools/ops/suricata_setup.sh <vm-ip>` (root, once) | installs Suricata + suricata-update, Emerging Threats Open rules (daily update timer), service `sentinel-suricata` (IDS only, nothing blocked) on the card that has `<vm-ip>`, HOME_NET = that network, `adm` read access to `/var/log/suricata`; proves detection with testmynids.org (SID 2100498) |
| `tools/collector/suricata_collector.py` | reads `eve.json`; sends IDS alerts, DNS lookups, web requests, TLS connections; summarises probes into one `port_scan` event per scanner (sent when the scan goes quiet, with real totals); ignores the collectors' own uploads (`--ignore ip:port`) except alerts |
| `tools/ops/install_suricata_collector.sh --key-id … --ignore <ip>:8443` | user service `sentinel-suricata-collector` |

Also sent (part 2): `admin_connection` — first sight of a real session between two internal machines on an admin port
(SSH, SMB, RDP, WinRM, RPC, VNC; at most once per pair and port every 10 minutes) and `beacon_suspected` — one summary
when an internal machine calls the same outside address and port at regular intervals (≥ 6 times, 10 s–1 h apart,
jitter ≤ 20 %; DNS/NTP excluded).

Rules: `Network attack signature (severe)` / `Network attack signature` / `Network signature (informational)` by Suricata
severity 1/2/3; `Port scan or host sweep` (T1046); `One machine connecting to admin services on many machines`
(behaviour: 3 internal targets in 10 minutes, fires once, tunable; T1021/T1570); `Possible beaconing` (T1071/T1573).
Dashboard → **Network** page: activity counts, network alerts by rule, top signatures and their sources, scans, admin
connections between internal machines, possible beacons, most looked-up domains and TLS sites (1 h / 24 h / 7 days). Domains, URLs and IPs are checked against threat intelligence.
Key facts → Network: protocol, signature (SID, category, MITRE technique from the rule), web request and user agent,
domain looked up, TLS server name, scan totals and answered ports; "Target machine" is the destination.

Visibility: the sensor always sees its own machine's traffic. It also sees other VMs' traffic when VMware lets a
promiscuous adapter see the virtual network (default for VMware Workstation on Windows hosts); check with a scan from
Kali against the Windows VM.
Noise: severity 3 (informational) signatures can be frequent — tune on the Rules page (disable or raise the bar).
