# SpeedScanner
 HEAD
go going


SpeedScanner is a small, open-source Python network scanner. It is designed to
be readable and useful for learning about network discovery and port scanning.

> **Important:** Only scan devices and networks that you own or have explicit
> permission to test. Scanning systems without permission can violate laws,
> contracts, or network policies.

## Features

- Host discovery using the system `ping` command, followed by TCP probes.
- Asynchronous TCP connect scans and UDP scans.
- Optional TCP SYN scans using Scapy.
- Basic service identification and banner grabbing.
- Heuristic OS guesses using TTL, TCP window, open ports, and banners.
- Targets as IP addresses, CIDR networks, IPv4 ranges, hostnames, or files.
- Adjustable concurrency, timeout, and probe rate.
- Optional randomized target order.
- Text, JSON, and CSV reports.
- Colored text output in interactive terminals.

SpeedScanner is a learning project, not a drop-in replacement for Nmap. Its
service and OS detection are intentionally simple and can be wrong. UDP
timeouts are ambiguous: a quiet port may be open, or a firewall may be
filtering it.

## Requirements

- Python 3.10 or newer.
- Scapy is needed for `-sS` SYN scans and raw-packet OS fingerprinting.
- SYN scans may need administrator/root privileges. On Windows, Scapy may
  also require Npcap.

## Install

Clone or download the project, then run these commands from the project folder:
df5cf56 (Add SpeedScanner)
