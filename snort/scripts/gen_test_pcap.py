#!/usr/bin/env python3
"""Sinh pcap kiểm thử cho nhánh Snort của đồ án Hybrid IDS (không cần scapy).

Topology: hacker 192.168.189.139 -> victim 192.168.189.161
Sinh kịch bản cho cả 3 nhóm tấn công:
  - DDoS/DoS   : SYN/RST/ICMP/UDP flood, DNS amplification, HTTP GET flood
  - Port scan  : FIN / XMAS / NULL
  - Brute force: SSH (SYN + connection flood), RDP connection flood,
                 HTTP POST login + 401, FTP 530, Telnet login

Cách dùng:
  python3 gen_test_pcap.py <out.pcap>
"""
import struct, socket, sys

H = "192.168.189.139"   # hacker
V = "192.168.189.161"   # victim
MAC_H = bytes.fromhex("001122334455")
MAC_V = bytes.fromhex("66778899aabb")

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20

pkts = []
clock = [0]


def push(pkt, dt=1000):
    clock[0] += dt
    t = clock[0]
    pkts.append((t // 1000000, t % 1000000, pkt))


def gap(sec=2):
    clock[0] += sec * 1000000


def csum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ipv4(src, dst, proto, payload, ident=0):
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, ident, 0x4000, 64,
                      proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    c = csum(hdr)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, ident, 0x4000, 64,
                      proto, c, socket.inet_aton(src), socket.inet_aton(dst))
    return hdr + payload


def tcp(src, dst, sport, dport, seq, ack, flags, payload=b""):
    off_flags = (5 << 12) | flags
    seg = struct.pack("!HHIIHHHH", sport, dport, seq, ack, off_flags, 65535, 0, 0) + payload
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton(src), socket.inet_aton(dst), 0, 6, len(seg))
    c = csum(pseudo + seg)
    seg = struct.pack("!HHIIHHHH", sport, dport, seq, ack, off_flags, 65535, c, 0) + payload
    return ipv4(src, dst, 6, seg)


def udp(src, dst, sport, dport, payload=b""):
    ln = 8 + len(payload)
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton(src), socket.inet_aton(dst), 0, 17, ln)
    seg = struct.pack("!HHHH", sport, dport, ln, 0) + payload
    c = csum(pseudo + seg)
    seg = struct.pack("!HHHH", sport, dport, ln, c) + payload
    return ipv4(src, dst, 17, seg)


def icmp_echo(src, dst, payload=b"ABCDEFGH"):
    hdr = struct.pack("!BBHHH", 8, 0, 0, 1, 1)
    c = csum(hdr + payload)
    return ipv4(src, dst, 1, struct.pack("!BBHHH", 8, 0, c, 1, 1) + payload)


def eth(src_mac, dst_mac, payload):
    return dst_mac + src_mac + struct.pack("!H", 0x0800) + payload


def write_pcap(path, packets):
    with open(path, "wb") as f:
        f.write(struct.pack("!IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for sec, usec, pkt in packets:
            f.write(struct.pack("!IIII", sec, usec, len(pkt), len(pkt)))
            f.write(pkt)


def session(sport, dport, req=b"", resp=b"", isn_c=10000, isn_s=20000, close=True):
    """Một phiên TCP đầy đủ (bắt tay + request/response + đóng)."""
    push(eth(MAC_H, MAC_V, tcp(H, V, sport, dport, isn_c, 0, SYN)))
    push(eth(MAC_V, MAC_H, tcp(V, H, dport, sport, isn_s, isn_c + 1, SYN | ACK)))
    push(eth(MAC_H, MAC_V, tcp(H, V, sport, dport, isn_c + 1, isn_s + 1, ACK)))
    cseq, sseq = isn_c + 1, isn_s + 1
    if req:
        push(eth(MAC_H, MAC_V, tcp(H, V, sport, dport, cseq, sseq, PSH | ACK, req)))
        cseq += len(req)
    if resp:
        push(eth(MAC_V, MAC_H, tcp(V, H, dport, sport, sseq, cseq, PSH | ACK, resp)))
        sseq += len(resp)
    push(eth(MAC_H, MAC_V, tcp(H, V, sport, dport, cseq, sseq, ACK)))
    if close:
        push(eth(MAC_H, MAC_V, tcp(H, V, sport, dport, cseq, sseq, FIN | ACK)))
        push(eth(MAC_V, MAC_H, tcp(V, H, dport, sport, sseq, cseq + 1, FIN | ACK)))


# ================= DDoS / DoS =================
for i in range(150):  # SYN flood (1000001)
    push(eth(MAC_H, MAC_V, tcp(H, V, 40000 + i, 80, 1000 + i, 0, SYN)))
gap()
for i in range(120):  # RST flood (1000002)
    push(eth(MAC_H, MAC_V, tcp(H, V, 40500 + i, 80, 2000 + i, 0, RST | ACK)))
gap()
for i in range(120):  # ICMP echo flood (1000003)
    push(eth(MAC_H, MAC_V, icmp_echo(H, V)))
gap()
for i in range(120):  # UDP flood (1000004)
    push(eth(MAC_H, MAC_V, udp(H, V, 42000 + i, 53, b"x" * 4)))
gap()
for i in range(3):    # DNS amplification (1000005)
    push(eth(MAC_V, MAC_H, udp(V, H, 53, 43000 + i, b"D" * 700)))
gap()

# HTTP GET flood: 120 GET request trong ~1.2s -> vượt detection_filter (100/5s) (1000006)
for i in range(120):
    session(44000 + i, 80, b"GET / HTTP/1.1\r\nHost: victim\r\n\r\n", b"",
            isn_c=1000 + i * 100, isn_s=50000 + i * 100)
gap()

# ================= Port scan =================
for port in range(20, 30):
    push(eth(MAC_H, MAC_V, tcp(H, V, 44000, port, 3000, 0, FIN)))             # FIN  (1001001)
    push(eth(MAC_H, MAC_V, tcp(H, V, 44001, port, 3001, 0, FIN | URG | PSH)))  # XMAS (1001002)
    push(eth(MAC_H, MAC_V, tcp(H, V, 44002, port, 3002, 0, 0)))               # NULL (1001003)
gap()

# ================= Brute force =================
# SSH SYN flood (1002002)
for i in range(40):
    push(eth(MAC_H, MAC_V, tcp(H, V, 45000 + i, 22, 7000 + i, 0, SYN)))
gap()
# SSH connection flood: 35 phiên established tới SSH (1002001)
for i in range(35):
    session(45100 + i, 22, b"", b"", isn_c=2000 + i * 50, isn_s=60000 + i * 50, close=False)
gap()
# RDP connection flood: 35 phiên established tới 3389 (1002007)
for i in range(35):
    session(45200 + i, 3389, b"", b"", isn_c=3000 + i * 50, isn_s=70000 + i * 50, close=False)
gap()
# HTTP POST /login + 401 (1002004 + 1002005)
body = b"username=a&pass=b"
http_req = (b"POST /login HTTP/1.1\r\nHost: victim\r\nContent-Type: "
            b"application/x-www-form-urlencoded\r\nContent-Length: " + str(len(body)).encode()
            + b"\r\n\r\n" + body)
http_resp = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"
session(46000, 80, http_req, http_resp, isn_c=10000, isn_s=20000)
gap()
# FTP login failure 530 (1002003)
session(47000, 21, b"USER admin\r\n", b"530 Login incorrect.\r\n", isn_c=11000, isn_s=21000)
gap()
# Telnet login attempt (1002006)
session(48000, 23, b"login: ", b"", isn_c=12000, isn_s=22000)

out = sys.argv[1] if len(sys.argv) > 1 else "/tmp/test_all.pcap"
write_pcap(out, pkts)
print("wrote %s with %d packets" % (out, len(pkts)))
