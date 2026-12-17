# Kali attack test — 2026-12-16 (lab: Ubuntu 192.168.159.142, Windows 10 Home 192.168.159.143, Kali 192.168.159.145)

Purpose: prove that live attacks against both monitored VMs raise the right alerts with the right analyst facts.
Throwaway accounts `labvictim` on both VMs; payloads only printed a line; nothing destructive was run.
Scored with the read-only `tools/ops/alert_report.py`.

## Result: Ubuntu 6/6, Windows 5/5, plus Microsoft Defender

| Attack (from Kali unless noted) | Alert(s) | Result |
|---|---|---|
| SSH: 6 wrong passwords, then success | Brute force from one source; Successful login after repeated failures (critical) | ✅ attacker IP, user, host |
| `curl … \| sh` over SSH | Download and execute | ✅ |
| `/tmp/.lab_tool` | Program run from a temporary folder | ✅ |
| `base64 -d \| sh` | Encoded payload run | ✅ |
| `bash -i >& /dev/tcp/…` | Reverse shell command | ✅ (×3 for one action — noise, see below) |
| SMB: 6 wrong passwords, then success | Brute force; Successful login after repeated failures, logon type "network" | ✅ after fix 1 |
| Windows (local): encoded PowerShell | Encoded PowerShell command | ✅ |
| Windows: download hidden inside `-EncodedCommand` | PowerShell download and run | ✅ after fix 2 |
| Windows: program in `C:\Users\Public` | Program run from a shared or temporary Windows folder | ✅ |
| Windows: `schtasks /create` | Scheduled task created (with the task's command) | ✅ after fix 1 |
| Windows: certutil download | — | Blocked by Defender before it ran |
| Windows: EICAR test file | Antivirus detected a threat | ✅ after fix 3 |

## Defects found and fixed (commit d9d322e)
1. **Feedback loop**: Sysmon recorded the collector's own uploads; the collector uploaded them, endlessly; real events
   queued behind (Security 335, Sysmon 690 records behind). Fixed in the collector and the Sysmon configuration
   (python.exe + ingestion IP + port must all match). Verified live: 0 own-upload events per minute, caught up.
2. **Commands hidden in encoding**: rules now read `fields.process.command_line.expanded` (decoded text appended).
3. **Antivirus detections** were not collected: Microsoft Defender 1116/1117 added; rule "Antivirus detected a threat".
Earlier in H3.2: PowerShell 5.1 certificate callback (curl.exe), Sysmon schema element, Windows account description length.

## Noise and follow-ups (H4)
- One reverse-shell action raised 3 alerts (parent `bash -c`, `timeout`, child shell): group per session/parent.
- One hydra + one nxc login raised 2 "success after failures" alerts: group per source/user/window.
- Windows idle PC sends ~80 events/minute (Sysmon process starts of Windows background programs): tune for scale.
- A newly collected log starts at its current end by design (Defender history before the update was not sent).
