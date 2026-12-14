Network Packet Sniffer with Anomaly Detection and Incident Reporting

A desktop tool that captures live network traffic, detects common attacks, and explains what it found in a ready-to-read incident report.

It combines three things: live packet capture with Scapy, a rule-based detection engine (port scans, SYN floods, ARP spoofing and more), and automatic alerting by email. Every detection comes with a severity, a source and a description, so the result is never a black box.

Author: Shaik Asma
Based on: an earlier version of this tool built during a Cyber Security Internship at Supraja Technologies (see [Acknowledgements](#acknowledgements))

> Educational and defensive use only. Capture traffic only on networks you own or have permission to monitor. This is a learning project, not a replacement for professional security tools.

Screenshots:



| ![user_interface](screenshots/user_interface.png) | ![anomalies](screenshots/anomalies.png) |
| ![report](screenshots/report.png) | ![Statistics](screenshots/statistics.png) |


## Features

- **Live capture** of TCP, UDP, ICMP and ARP traffic with a filter dropdown and an interface selector
- **Five detections**, each with a severity level:

  | Detection | Severity | What it catches |
  |---|---|---|
  | `PORT_SCAN` | HIGH | one source touching many different ports within the time window |
  | `SYN_FLOOD` | HIGH | a burst of bare SYN packets from one source |
  | `ARP_SPOOFING` | HIGH | an IP address suddenly changing its MAC address |
  | `SUSPICIOUS_PORT` | MEDIUM | traffic to ports often abused by attackers (Telnet, SMB, RDP, VNC and others) |
  | `HIGH_TRAFFIC` | MEDIUM | overall packet rate above the threshold |

- **Real-time email alerts** for HIGH-severity events, with a cooldown so your inbox is not flooded
- **Incident report** with an executive summary, the detected anomalies, port scan analysis and security recommendations. It can be emailed straight from the app.
- **Exports:** the capture as `.pcap` (opens in Wireshark) and the anomalies as CSV and JSON
- **Session password** required to start and stop capturing; the email password is stored encrypted
- **Configurable thresholds** through an optional `thresholds.json`

## How detection works

- Detection runs on a **sliding time window** (60 seconds by default). A port scan means many *different* ports from one source inside that window, not over the whole session.
- The same alert (same type and same source) is reported **once per minute**, so a single scan does not create thousands of duplicate entries.
- Default thresholds: 20 ports for a port scan, 100 bare SYN packets for a SYN flood, 100 packets per second for high traffic. You can change them in `thresholds.json` (see `thresholds.example.json`).
- The detection engine has **no GUI or Scapy dependency**, so it is covered by unit tests.

### Verified results

I tested it by scanning my own home network with Nmap while the sniffer was running. The sniffer reported the port scan (74 different ports from one source), a SYN flood and several suspicious-port connections, and the incident report listed them with recommendations. The 10 unit tests for the detection engine all pass.

## What I learned: bugs I found by testing

Reading the code and testing every feature showed that the first version looked finished but had real problems:

1. **`HIGH_TRAFFIC` could never trigger.** The packet buffer held at most 1000 packets over a 60-second window, so the highest possible rate was about 16 packets per second, far below the threshold of 100. I rewrote it as a proper sliding window, and added a regression test.
2. **Port scans were counted forever.** Ports from one source piled up for the whole session, so a long capture of normal traffic would eventually be called a "port scan". Now ports expire with the time window.
3. **Stop Sniffing did not stop the capture.** It only changed a flag. The capture now runs through Scapy's `AsyncSniffer`, which can really be stopped.
4. **UDP and ICMP traffic was never written to the log,** so those filters produced empty logs and empty reports. All IP traffic and ARP are logged now.
5. **Capture errors were silent.** A missing Npcap or missing Administrator rights showed "started" while nothing was captured. The error is now reported.
6. **Files were created in whatever folder the terminal was in,** which fails when the terminal opens in `C:\Windows\System32`. Data, reports and config now live next to `bn.py`.

The takeaway: a tool that runs is not the same as a tool that works. Testing each feature one by one found what a quick demo hid.

## Limitations

- **Rule-based thresholds.** On a busy network they can raise false alarms, and a slow, careful scan can stay under them. Tune `thresholds.json` for your network.
- **Detection only sees what the filter lets through.** Use the **All** filter for port-scan and ARP-spoofing detection.
- **IPv6 traffic is not analysed.**
- **The detection logic is unit-tested; the GUI and live capture were tested manually,** on Windows only.
- **Loopback traffic (127.0.0.1) is usually not captured on Windows,** so test against another device on your own network.
- **Email alerts need a Gmail App Password** (or another SMTP account). A normal Gmail password will not work.
- The sniffer shows IP addresses first, and host names appear once the background lookup finishes.

## Setup

1. Clone the repository and open the folder.
2. Install the capture driver: [Npcap](https://npcap.com/) on Windows, or `libpcap` on Linux and macOS.
3. Install the dependencies:
   ```
   pip install -r requirements.txt
   ```
4. Run the app as **Administrator** (Windows) or with `sudo` (Linux and macOS):
   ```
   python bn.py
   ```
5. On the first run you can set up email alerts with a Gmail [App Password](https://myaccount.google.com/apppasswords). The session password is emailed to you, or shown in a window with a Copy button if you skip email.
6. Choose a filter (use **All**), click **Start Sniffing**, and enter the session password.

Captures are saved in `data/` and reports in `reports/`, next to `bn.py`.

### Optional: change the thresholds

Copy `thresholds.example.json` to `thresholds.json` and edit the values. Missing values fall back to the defaults.

### Running the tests

```
python -m unittest discover -s tests -v
```

### Building an .exe (Windows)

```
pip install pyinstaller
pyinstaller --onefile --windowed --name="PacketSniffer" bn.py
```
Publish the `.exe` under GitHub **Releases** rather than committing it.

## Project structure

```
bn.py                    Desktop app and detection engine
tests/                   Unit tests for the detection engine
thresholds.example.json  Optional detection settings
project_info.html        Project information page
requirements.txt         Dependencies
screenshots/             Images used in this README
```

## Acknowledgements

This project grew out of an earlier version of this tool built during a Cyber Security Internship at Supraja Technologies. Built with [Scapy](https://scapy.net/) for packet capture.

## What I added

- A rewritten detection engine with time-window logic and alert de-duplication
- New detections: SYN flood and ARP spoofing
- Real Stop Sniffing, plus start-up error reporting
- `.pcap` export, CSV and JSON anomaly export, and configurable thresholds
- A Select Interface option and an Open Data Folder button
- Encrypted storage of the email password, a stronger session password, and a Copy button for it
- Unit tests, and the bug write-up above

## License

MIT License. See the [LICENSE](LICENSE) file.
