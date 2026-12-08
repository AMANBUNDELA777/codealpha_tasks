#!/usr/bin/env python3
"""
Network packet sniffer using Scapy and raw sockets.

Shows source/destination MAC and IP addresses, ports, protocol, TCP flags
and payload (hex + ASCII dump) for every captured packet.

Only capture traffic on networks you own or have permission to monitor.
Requires admin/root privileges.

Examples:
  sudo python3 packet_sniffer.py                      # compact one-line output
  sudo python3 packet_sniffer.py -v                   # detailed output with payload dump
  sudo python3 packet_sniffer.py -v --max-payload 128 # show up to 128 payload bytes
  sudo python3 packet_sniffer.py -f "tcp port 80" -c 50 -w out.pcap
  sudo python3 packet_sniffer.py --mode socket -v -c 20

Install:  pip install scapy
Windows:  also install Npcap (https://npcap.com) for Scapy.
"""

import argparse
import platform
import socket
import struct
import sys
from datetime import datetime

# --------------------------------------------------------------------------
# Output helpers (shared by both modes)
# --------------------------------------------------------------------------

def hexdump(data, limit):
    """Return a hex + ASCII dump of the first `limit` bytes of data."""
    data = data[:limit]
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"        {i:04x}  {hx:<47}  |{asc}|")
    return "\n".join(lines)


def service_name(port, proto):
    try:
        return socket.getservbyport(port, proto.lower())
    except (OSError, OverflowError):
        return None


def mac_fmt(b):
    return ":".join(f"{x:02x}" for x in b)


def render(n, ts, d, verbose, limit):
    """Print one packet. `d` is a dict with keys:
    proto, src_ip, dst_ip, src_mac, dst_mac, ttl, sport, dport, flags, extra, payload
    """
    proto = d.get("proto", "OTHER")
    src = d.get("src_ip", "?")
    dst = d.get("dst_ip", "?")
    sport, dport = d.get("sport"), d.get("dport")
    payload = d.get("payload", b"")

    s = f"{src}:{sport}" if sport is not None else src
    t = f"{dst}:{dport}" if dport is not None else dst
    line = f"[{n:>5}] {ts} {proto:<5} {s} -> {t}"
    if d.get("flags"):
        line += f" flags={d['flags']}"
    if d.get("extra"):
        line += f" {d['extra']}"
    line += f" payload={len(payload)}B"
    print(line)

    if not verbose:
        return

    if d.get("src_mac"):
        print(f"      MAC      : {d['src_mac']} -> {d.get('dst_mac', '?')}")
    ip_line = f"{src} -> {dst}"
    if d.get("ttl") is not None:
        ip_line += f"  (ttl={d['ttl']})"
    print(f"      IP       : {ip_line}")
    print(f"      Protocol : {proto}")
    if sport is not None:
        svc = service_name(dport, proto) or service_name(sport, proto)
        print(f"      Ports    : {sport} -> {dport}" + (f"  ({svc})" if svc else ""))
    if d.get("flags"):
        print(f"      Flags    : {d['flags']}")
    if d.get("extra"):
        print(f"      Info     : {d['extra']}")
    if payload:
        shown = min(len(payload), limit)
        print(f"      Payload  : {len(payload)} bytes (showing first {shown})")
        print(hexdump(payload, limit))
    else:
        print("      Payload  : none")
    print()


# --------------------------------------------------------------------------
# Mode 1: Scapy
# --------------------------------------------------------------------------

def scapy_info(pkt):
    """Convert a Scapy packet into the generic info dict used by render()."""
    from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP, DNS, Ether

    d = {"proto": "OTHER", "payload": b""}
    if pkt.haslayer(Ether):
        d["src_mac"] = pkt[Ether].src
        d["dst_mac"] = pkt[Ether].dst

    if pkt.haslayer(ARP):
        a = pkt[ARP]
        d.update(proto="ARP", src_ip=a.psrc, dst_ip=a.pdst,
                 src_mac=a.hwsrc, dst_mac=a.hwdst,
                 extra="who-has" if a.op == 1 else "is-at")
        return d

    if pkt.haslayer(IP):
        ip = pkt[IP]
        d["ttl"] = ip.ttl
        proto_num = ip.proto
    elif pkt.haslayer(IPv6):
        ip = pkt[IPv6]
        d["ttl"] = ip.hlim
        proto_num = ip.nh
    else:
        d["extra"] = pkt.summary()
        return d

    d["src_ip"], d["dst_ip"] = ip.src, ip.dst

    if pkt.haslayer(TCP):
        t = pkt[TCP]
        d.update(proto="TCP", sport=t.sport, dport=t.dport,
                 flags=str(t.flags), payload=bytes(t.payload))
    elif pkt.haslayer(UDP):
        u = pkt[UDP]
        d.update(proto="UDP", sport=u.sport, dport=u.dport, payload=bytes(u.payload))
        if pkt.haslayer(DNS) and pkt[DNS].qd is not None:
            d["extra"] = "DNS query=" + pkt[DNS].qd.qname.decode(errors="replace")
    elif pkt.haslayer(ICMP):
        i = pkt[ICMP]
        d.update(proto="ICMP", extra=f"type={i.type} code={i.code}", payload=bytes(i.payload))
    else:
        d.update(proto=f"IP/{proto_num}", payload=bytes(ip.payload))
    return d


def run_scapy(iface, bpf_filter, count, pcap_file, verbose, limit):
    try:
        from scapy.all import sniff, PcapWriter
    except ImportError:
        sys.exit("Scapy not installed. Run: pip install scapy")

    writer = PcapWriter(pcap_file, append=True, sync=True) if pcap_file else None
    counter = {"n": 0}

    def handle(pkt):
        counter["n"] += 1
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        render(counter["n"], ts, scapy_info(pkt), verbose, limit)
        if writer:
            writer.write(pkt)

    print(f"[*] Scapy capture started (iface={iface or 'default'}, filter={bpf_filter or 'none'}). Ctrl+C to stop.")
    try:
        sniff(iface=iface, filter=bpf_filter, prn=handle, count=count, store=False)
    except PermissionError:
        sys.exit("Permission denied. Run as root/Administrator.")
    except KeyboardInterrupt:
        pass
    finally:
        if writer:
            writer.close()
    print(f"\n[*] Captured {counter['n']} packets" + (f", saved to {pcap_file}" if pcap_file else ""))


# --------------------------------------------------------------------------
# Mode 2: Raw sockets (standard library only)
# --------------------------------------------------------------------------

def parse_ipv4(data):
    ihl = (data[0] & 0x0F) * 4
    ttl, proto, src, dst = struct.unpack("!8xBB2x4s4s", data[:20])
    return ttl, proto, socket.inet_ntoa(src), socket.inet_ntoa(dst), data[ihl:]


def parse_transport(proto, seg):
    """Decode TCP / UDP / ICMP from the IP payload."""
    if proto == 6 and len(seg) >= 20:
        sport, dport, seq, _ack, off_flags = struct.unpack("!HHLLH", seg[:14])
        hdr_len = (off_flags >> 12) * 4
        bits = off_flags & 0x3F
        flags = "".join(c for bit, c in ((0x20, "U"), (0x10, "A"), (0x08, "P"),
                                         (0x04, "R"), (0x02, "S"), (0x01, "F")) if bits & bit)
        return {"proto": "TCP", "sport": sport, "dport": dport, "flags": flags,
                "extra": f"seq={seq}", "payload": seg[hdr_len:]}
    if proto == 17 and len(seg) >= 8:
        sport, dport, _length = struct.unpack("!HHH", seg[:6])
        return {"proto": "UDP", "sport": sport, "dport": dport, "payload": seg[8:]}
    if proto == 1 and len(seg) >= 4:
        t, code = struct.unpack("!BB", seg[:2])
        return {"proto": "ICMP", "extra": f"type={t} code={code}", "payload": seg[8:]}
    return {"proto": f"IP/{proto}", "payload": seg}


def parse_arp(data):
    if len(data) < 28:
        return {"proto": "ARP"}
    _ht, _pt, _hl, _pl, op, smac, sip, dmac, dip = struct.unpack("!HHBBH6s4s6s4s", data[:28])
    return {"proto": "ARP", "src_ip": socket.inet_ntoa(sip), "dst_ip": socket.inet_ntoa(dip),
            "src_mac": mac_fmt(smac), "dst_mac": mac_fmt(dmac),
            "extra": "who-has" if op == 1 else "is-at"}


def run_socket(count, verbose, limit):
    system = platform.system()
    counter = 0

    try:
        if system == "Windows":
            host = socket.gethostbyname(socket.gethostname())
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            sock.bind((host, 0))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            has_eth = False
        elif system == "Linux":
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))  # ETH_P_ALL
            has_eth = True
        else:
            sys.exit(f"Raw socket mode isn't supported on {system} (no AF_PACKET). Use --mode scapy.")
    except PermissionError:
        sys.exit("Permission denied. Run as root/Administrator.")

    print("[*] Raw socket capture started. Ctrl+C to stop.")
    try:
        while count == 0 or counter < count:
            data, _ = sock.recvfrom(65535)
            ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
            info = {}

            if has_eth:
                dst_mac, src_mac, eth_type = struct.unpack("!6s6sH", data[:14])
                info["src_mac"], info["dst_mac"] = mac_fmt(src_mac), mac_fmt(dst_mac)
                data = data[14:]
                if eth_type == 0x0806:
                    info.update(parse_arp(data))
                    counter += 1
                    render(counter, ts, info, verbose, limit)
                    continue
                if eth_type != 0x0800:  # not IPv4
                    info.update(proto="ETH", extra=f"type=0x{eth_type:04x}", payload=data)
                    counter += 1
                    render(counter, ts, info, verbose, limit)
                    continue

            if len(data) < 20 or (data[0] >> 4) != 4:
                continue

            ttl, proto, src, dst, seg = parse_ipv4(data)
            info.update(src_ip=src, dst_ip=dst, ttl=ttl)
            info.update(parse_transport(proto, seg))
            counter += 1
            render(counter, ts, info, verbose, limit)
    except KeyboardInterrupt:
        pass
    finally:
        if system == "Windows":
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        sock.close()
    print(f"\n[*] Captured {counter} packets")


# --------------------------------------------------------------------------

def main():
    p = argparse.ArgumentParser(description="Network packet sniffer (Scapy / raw sockets)")
    p.add_argument("--mode", choices=["scapy", "socket"], default="scapy", help="capture backend (default: scapy)")
    p.add_argument("-i", "--iface", help="network interface (scapy mode), e.g. eth0, wlan0")
    p.add_argument("-f", "--filter", help='BPF filter (scapy mode), e.g. "tcp port 443"')
    p.add_argument("-c", "--count", type=int, default=0, help="stop after N packets (0 = unlimited)")
    p.add_argument("-w", "--pcap", help="save packets to a .pcap file (scapy mode)")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="detailed output: MACs, IPs, ports, service, flags and payload dump")
    p.add_argument("--max-payload", type=int, default=64,
                   help="max payload bytes to display in verbose mode (default: 64)")
    args = p.parse_args()

    if args.mode == "scapy":
        run_scapy(args.iface, args.filter, args.count, args.pcap, args.verbose, args.max_payload)
    else:
        run_socket(args.count, args.verbose, args.max_payload)


if __name__ == "__main__":
    main()
