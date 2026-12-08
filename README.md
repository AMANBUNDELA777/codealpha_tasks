# Packet Sniffer

A simple network packet capture tool written in Python. It supports two capture backends:

- **Scapy mode**: high-level capture with BPF filters, interface selection and `.pcap` export.
- **Socket mode**: standard-library only (`socket` + `struct`), decoding headers by hand.



## Features

- Live capture with a one-line summary per packet
- Decodes Ethernet, IPv4/IPv6, TCP (with flags), UDP, ICMP, ARP and DNS queries
- BPF filtering (Scapy mode), e.g. `tcp port 443`
- Save captures to `.pcap` for analysis in Wireshark (Scapy mode)
- Stop automatically after N packets

## Requirements

- Python 3.8+
- Administrator / root privileges
- [Scapy](https://scapy.net) (Scapy mode only)
- **Windows:** [Npcap](https://npcap.com) (needed by Scapy)

## Installation

```bash
pip install scapy
```

If `pip` isn't recognised, use `python -m pip install scapy`.

## Usage

Run these in a terminal, in the folder containing `packet_sniffer.py`.

**Linux / macOS**

```bash
sudo python3 packet_sniffer.py [options]
```

**Windows** (open Command Prompt or PowerShell as Administrator)

```
python packet_sniffer.py [options]
```

### Options

| Option | Description |
|---|---|
| `--mode {scapy,socket}` | Capture backend (default: `scapy`) |
| `-i`, `--iface` | Network interface, e.g. `eth0`, `wlan0` (Scapy mode) |
| `-f`, `--filter` | BPF filter, e.g. `"tcp port 80"` (Scapy mode) |
| `-c`, `--count` | Stop after N packets (`0` = unlimited) |
| `-w`, `--pcap` | Save packets to a `.pcap` file (Scapy mode) |
| `-v`, `--verbose` | Detailed output: MACs, IPs, ports, service, flags and payload dump |
| `--max-payload N` | Max payload bytes to display in verbose mode (default: 64) |

### Examples

```bash
# Capture everything until Ctrl+C
sudo python3 packet_sniffer.py

# Capture 20 packets and save them
sudo python3 packet_sniffer.py -c 20 -w capture.pcap

# Only HTTPS traffic on Wi-Fi
sudo python3 packet_sniffer.py -i wlan0 -f "tcp port 443"

# Only DNS traffic
sudo python3 packet_sniffer.py -f "udp port 53"

# Detailed view with payload dump (up to 128 bytes)
sudo python3 packet_sniffer.py -v --max-payload 128

# Pure-Python raw socket mode
sudo python3 packet_sniffer.py --mode socket -c 20
```

### Sample output (compact)

```
[    1] 14:02:11.532 TCP  192.168.1.5:51234 -> 142.250.80.46:443 flags=PA payload=517B
[    2] 14:02:11.540 UDP  192.168.1.5:55012 -> 8.8.8.8:53 DNS query=example.com.
[    3] 14:02:11.601 ARP who-has 192.168.1.1 (from 192.168.1.5 / aa:bb:cc:dd:ee:ff)
```

### Sample output (verbose, `-v`)

```
[    1] 14:02:11.532 TCP   192.168.1.5:51234 -> 93.184.216.34:80 flags=PA payload=37B
      MAC      : aa:bb:cc:00:00:01 -> aa:bb:cc:00:00:02
      IP       : 192.168.1.5 -> 93.184.216.34  (ttl=64)
      Protocol : TCP
      Ports    : 51234 -> 80  (http)
      Flags    : PA
      Payload  : 37 bytes (showing first 37)
        0000  47 45 54 20 2f 20 48 54 54 50 2f 31 2e 31 0d 0a  |GET / HTTP/1.1..|
        0010  48 6f 73 74 3a 20 65 78 61 6d 70 6c 65 2e 63 6f  |Host: example.co|
        0020  6d 0d 0a 0d 0a                                   |m....|
```

### What each field means

| Field | Meaning |
|---|---|
| Source / Destination IP | Who sent the packet and who it is going to |
| MAC | Hardware addresses on the local network (Ethernet) |
| Ports | Source and destination port; the destination port usually identifies the service (80 = HTTP, 443 = HTTPS, 53 = DNS) |
| Protocol | TCP, UDP, ICMP, ARP, etc. |
| Flags | TCP control bits: S = SYN, A = ACK, P = PSH, F = FIN, R = RST, U = URG |
| TTL | Remaining hops before the packet is dropped |
| Payload | The data carried by the packet, shown as hex plus ASCII |

## Finding your network interface

- **Linux:** `ip a`
- **macOS:** `ifconfig`
- **Windows:** `ipconfig` (or in Python: `from scapy.all import get_if_list; print(get_if_list())`)

## Platform notes

| Platform | Scapy mode | Socket mode |
|---|---|---|
| Linux | Yes | Yes (`AF_PACKET`) |
| Windows | Yes (needs Npcap) | Yes (`SIO_RCVALL`, IPv4 only, no Ethernet headers) |
| macOS | Yes | No (no `AF_PACKET`) |

## Troubleshooting

| Problem | Fix |
|---|---|
| `Permission denied` | Run with `sudo` (Linux/macOS) or as Administrator (Windows) |
| `Scapy not installed` | `pip install scapy` |
| No packets appear | Wrong interface, or no traffic. Open a website, or pass `-i <interface>` |
| Scapy errors on Windows | Install Npcap and tick "WinPcap API-compatible mode" |
| Socket mode unsupported | Use `--mode scapy` on macOS |

## Opening the capture in Wireshark

```bash
wireshark capture.pcap
```

Or open Wireshark and choose **File > Open**.

## Limitations

- Socket mode decodes IPv4 only and does not support filters or pcap export.
- Payloads are shown as a raw hex/ASCII dump, not decoded into application-level protocols.
- Encrypted traffic (HTTPS, etc.) can't be read, only its metadata.

