#!/usr/bin/env python3
"""Check pcap-path.py with synthetic captures, and with those of the Linux lab in pcap-evidence/ if present."""
import base64
import contextlib
import gzip
import http.client
import http.server
import importlib.util
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(HERE))
import build as B  # noqa: E402

TMP = tempfile.mkdtemp(prefix="pcappath-")
B.build(os.path.join(TMP, "pp.py"))
spec = importlib.util.spec_from_file_location("pp", os.path.join(TMP, "pp.py"))
pp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pp)

CL, FWI, FWO, SV = "00:00:00:00:00:01", "00:00:00:00:01:01", "00:00:00:00:01:02", "00:00:00:00:00:02"
fails = []


def check(name, cond, extra=""):
    print("%s %s%s" % ("ok  " if cond else "FAIL", name, "" if cond else "  " + str(extra)))
    if not cond:
        fails.append(name)


def mac(s):
    return bytes(int(x, 16) for x in s.split(":"))


def ip4(s):
    return bytes(int(x) for x in s.split("."))


def eth(s, d, body, et=0x0800, vlan=None):
    tag = struct.pack("!HH", 0x8100, vlan) if vlan is not None else b""
    return mac(d) + mac(s) + tag + struct.pack("!H", et) + body


def ip(s, d, proto, body, ttl=64, ident=1):
    return struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(body), ident, 0x4000, ttl, proto, 0) + ip4(s) + ip4(d) + body


def icmp(ty, ident, seq, data):
    return struct.pack("!BBHHH", ty, 0, 0, ident, seq) + data


def tcp(sp, dp, seq, ack, fl, data=b"", ts=1):
    opt = b"\x01\x01\x08\x0a" + struct.pack("!II", ts, 0)
    return struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 8 << 4, fl, 1000, 0, 0) + opt + data


def udp(sp, dp, data):
    return struct.pack("!HHHH", sp, dp, 8 + len(data), 0) + data


def write(name, pkts, big=False, nano=False, gz=False):
    e = ">" if big else "<"
    out = struct.pack(e + "IHHiIII", 0xA1B23C4D if nano else 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for t, d in sorted(pkts, key=lambda x: x[0]):
        ns = int(round(t * 1e9))
        out += struct.pack(e + "IIII", ns // 10**9, ns % 10**9 // (1 if nano else 1000), len(d), len(d)) + d
    p = os.path.join(TMP, name)
    with (gzip.open if gz else open)(p, "wb") as f:
        f.write(out)
    return p


def run(files, **kw):
    pts = pp.load(files, lambda m: None)
    return pp.analyze(pts, **kw)


def titles(r, kind):
    return [x["title"] for x in r.findings if x["kind"] == kind]


def names(r, j):
    return [r.dev.list[x]["name"] for x in j.path if x is not None and x >= 0]


def ping_case(drop=(), skew=0.5, drop_back=()):
    """client -[a]- FW (SNAT) -[b]- server"""
    a, b, t = [], [], 1000.0
    for q in range(1, 41):
        t += 0.2
        data = struct.pack("!I", q) * 10
        a.append((t, eth(CL, FWI, ip("10.0.0.1", "20.0.0.9", 1, icmp(8, 7, q, data), 64, q))))
        if q in drop:
            continue
        b.append((t + .0003 + skew, eth(FWO, SV, ip("20.0.0.1", "20.0.0.9", 1, icmp(8, 900, q, data), 63, q))))
        b.append((t + .0008 + skew, eth(SV, FWO, ip("20.0.0.9", "20.0.0.1", 1, icmp(0, 900, q, data), 64, q + 500))))
        if q not in drop_back:
            a.append((t + .0011, eth(FWI, CL, ip("20.0.0.9", "10.0.0.1", 1, icmp(0, 7, q, data), 63, q + 500))))
    return [write("in.pcap", a), write("out.pcap", b)]


# --- healthy: NAT and clock skew
r = run(ping_case())
off = abs(r.points[1].off - r.points[0].off) / 1e6
check("estimates a 500 ms clock skew", abs(off - 500) < 0.5, off)
check("no findings when healthy", not r.findings, r.findings)
check("one conversation across NAT", len(r.groups) == 1 and len(r.convs) == 1, [g.title for g in r.groups])
j = r.journeys[2]
check("one packet joined across two points", len(j.obs) == 2)
check("path is client - FW - server", len(set(names(r, j))) == 3 and names(r, j)[0] == "10.0.0.1" and names(r, j)[-1] == "20.0.0.9", names(r, j))
n = pp.nat_summary(r.groups[0])
check("detects SNAT and its reverse", {(x[2], x[3], x[4]) for x in n} == {("source", "10.0.0.1", "20.0.0.1"), ("destination", "20.0.0.1", "10.0.0.1")}, n)
check("both FW MACs are one device", len({x[0] for x in n}) == 1, n)

# --- forward packets vanish in the FW
r = run(ping_case(drop=(10, 11, 12, 13)))
loss = [x for x in r.findings if x["kind"] == "loss"]
check("detects 4 lost forward packets", len(loss) == 1 and len(loss[0]["js"]) == 4 and loss[0]["title"] == "4 packets disappear after in", loss and loss[0]["title"])
check("detects the unanswered stretch", any("4 in a row unanswered" in t for t in titles(r, "outage")), titles(r, "outage"))

# --- return packets vanish in the FW
r = run(ping_case(drop_back=(20, 21)))
loss = [x for x in r.findings if x["kind"] == "loss"]
check("the NAT address is drawn as the FW", not any(d["kind"] == "far" for d in r.dev.list), [d["name"] for d in r.dev.list])
check("detects lost return packets", len(loss) == 1 and loss[0]["title"].endswith(" after out") and "return" in loss[0]["detail"], loss)

# --- nothing gets through
r = run(ping_case(drop=range(1, 41)))
check("total failure is 'no reply at all'", any("no reply at all" in t for t in titles(r, "noans")), [x["title"] for x in r.findings])

# --- TSO: one big segment at a, three at b
a, b, t, seq = [], [], 2000.0, 1000
a.append((t, eth(CL, FWI, ip("10.0.0.1", "20.0.0.9", 6, tcp(5555, 80, seq - 1, 0, 2), 64))))
b.append((t + .0002, eth(FWO, SV, ip("10.0.0.1", "20.0.0.9", 6, tcp(5555, 80, seq - 1, 0, 2), 63))))
b.append((t + .0005, eth(SV, FWO, ip("20.0.0.9", "10.0.0.1", 6, tcp(80, 5555, 1, seq, 18), 64))))
a.append((t + .0007, eth(FWI, CL, ip("20.0.0.9", "10.0.0.1", 6, tcp(80, 5555, 1, seq, 18), 63))))
for k in range(12):
    t += .05
    body = bytes([k + 1]) * 1400 + bytes([k + 50]) * 1400 + bytes([k + 100]) * 1400
    a.append((t, eth(CL, FWI, ip("10.0.0.1", "20.0.0.9", 6, tcp(5555, 80, seq, 1, 24, body, k + 5), 64))))
    for m in range(3):
        b.append((t + .0002 + m * 1e-6, eth(FWO, SV, ip("10.0.0.1", "20.0.0.9", 6, tcp(5555, 80, seq + m * 1400, 1, 24 if m == 2 else 16, body[m * 1400:m * 1400 + 1400], k + 5), 63))))
    seq += 4200
    b.append((t + .0005, eth(SV, FWO, ip("20.0.0.9", "10.0.0.1", 6, tcp(80, 5555, 1, seq, 16, b"", k + 9), 64))))
    a.append((t + .0007, eth(FWI, CL, ip("20.0.0.9", "10.0.0.1", 6, tcp(80, 5555, 1, seq, 16, b"", k + 9), 63))))
r = run([write("in.pcap", a), write("out.pcap", b)])
check("TSO segments are not mistaken for loss", not titles(r, "loss") and not titles(r, "retx"), [x["title"] for x in r.findings])
check("TSO segments are flagged", sum("seg" in j.flags for j in r.journeys) == 24, sum("seg" in j.flags for j in r.journeys))

# --- unanswered SYN, retransmission, MTU
a = [(3000 + k, eth(CL, FWI, ip("10.0.0.1", "20.0.0.9", 6, tcp(6000, 443, 77, 0, 2, b"", k * 1000), 64))) for k in range(3)]
a.append((3010, eth(CL, FWI, ip("10.0.0.1", "8.8.8.8", 17, udp(5000, 53, b"x" * 20), 64))))
r = run([write("in.pcap", a)])
check("all SYNs unanswered", any("SYN" in t and "no reply at all" in t for t in titles(r, "noans")), [x["title"] for x in r.findings])
check("counts SYN retransmissions", titles(r, "retx") == ["TCP retransmission × 2"], titles(r, "retx"))
orig = ip("10.0.0.1", "20.0.0.9", 6, tcp(6000, 443, 5, 1, 24, b"z" * 1400, 9), 64)
a = [(3100, eth(CL, FWI, orig)), (3100.001, eth(FWI, CL, ip("10.0.0.254", "10.0.0.1", 1, struct.pack("!BBHHH", 3, 4, 0, 0, 1400) + orig[:28], 64)))]
r = run([write("in.pcap", a)])
check("MTU error is tied to its traffic", len(r.groups) == 1 and "MTU" in titles(r, "icmp")[0] and "1400" in r.findings[0]["detail"], [g.title for g in r.groups])

# --- MAC changes
def gw(m, t):
    return (t, eth(m, CL, ip("20.0.0.9", "10.0.0.1", 17, udp(99, 5000, struct.pack("!d", t)), 60)))
r = run([write("in.pcap", [gw(FWI if k < 10 else FWO, 4000 + k) for k in range(20)])])
check("detects a MAC change", titles(r, "macmove") == ["MAC of 20.0.0.9 changed"], titles(r, "macmove"))
r = run([write("in.pcap", [gw(FWI if k % 2 else FWO, 4000 + k) for k in range(20)])])
check("repeated MAC flips suggest a duplicate IP", len(titles(r, "dupip")) == 1)

# --- formats: big-endian, nanoseconds, gzip, VLAN, VXLAN, IPv6, truncation
inner = eth(CL, SV, ip("1.1.1.1", "2.2.2.2", 1, icmp(8, 1, 1, b"abcd" * 4)))
vx = eth(FWI, FWO, ip("9.9.9.1", "9.9.9.2", 17, udp(50000, 4789, struct.pack("!II", 0x08000000, 5001 << 8) + inner)), vlan=30)
p = write("vx.pcap", [(5000.123456789, vx)], big=True, nano=True, gz=False)
os.rename(p, p + ".x")
with open(p + ".x", "rb") as f, gzip.open(os.path.join(TMP, "vx.pcap.gz"), "wb") as g:
    g.write(f.read())
o = [pp.decode(*x) for x in pp.read_capture(os.path.join(TMP, "vx.pcap.gz"))][0]
check("decodes inside VXLAN", (o.tun, o.vni, o.osrc, o.src, o.proto) == ("VXLAN", 5001, "9.9.9.1", "1.1.1.1", "ICMP"), (o.tun, o.vni, o.src))
check("nanosecond timestamps", o.t % 10**9 in range(123456700, 123456800), o.t)
v6 = struct.pack("!IHBB", 6 << 28, 8 + 4, 17, 64) + bytes(15) + b"\1" + bytes(15) + b"\2" + udp(1, 2, b"abcd")
o = pp.decode(1, 0, 99, eth(CL, SV, v6, 0x86DD, vlan=7), 1)
check("IPv6 and VLAN", (o.src, o.dst, o.dport, o.vlan) == ("::1", "::2", 2, 7), (o.src, o.dst, o.dport, o.vlan))
p = write("cut.pcap", [(1, inner), (2, inner)])
with open(p, "r+b") as f:
    f.truncate(os.path.getsize(p) - 5)
check("truncated file is read as far as possible", len(list(pp.read_capture(p))) == 1)
for k in range(0, len(vx)):                              # no crash wherever it is cut
    pp.decode(1, 0, len(vx), vx[:k], 1)
check("truncated frames do not crash", True)

# --- EVPN: anycast gateway MAC on two leaves
GWM, R1, R2, A, Bm = "00:00:5e:00:01:01", "00:00:00:01:00:01", "00:00:00:01:00:02", "00:00:00:00:00:0a", "00:00:00:00:00:0b"


def vx(o1, o2, inner, vni=50001, ttl=64, port=4789, gpe=False):
    hdr = struct.pack("!II", 0x0C000003 if gpe else 0x08000000, vni << 8)
    return eth("00:00:00:02:00:01", "00:00:00:02:00:02", ip(o1, o2, 17, udp(50000, port, hdr + inner), ttl))


def evpn(sym=True, uplink=True):
    a, u, b = [], [], []
    for q in range(1, 21):
        t, d = 100 + q * .2, struct.pack("!I", q) * 10
        fw = lambda s, dm, ttl: eth(s, dm, ip("10.1.1.10", "10.1.2.20", 1, icmp(8, 7, q, d), ttl, q))
        rv = lambda s, dm, ttl: eth(s, dm, ip("10.1.2.20", "10.1.1.10", 1, icmp(0, 7, q, d), ttl, q + 99))
        a.append((t, fw(A, GWM, 64)))
        u.append((t + .0001, vx("9.9.9.1", "9.9.9.2", fw(R1, R2, 63) if sym else fw(GWM, Bm, 63))))
        b.append((t + .0002, fw(GWM, Bm, 62 if sym else 63)))
        b.append((t + .0004, rv(Bm, GWM, 64)))
        u.append((t + .0005, vx("9.9.9.2", "9.9.9.1", rv(R2, R1, 63) if sym else rv(GWM, A, 63))))
        a.append((t + .0006, rv(GWM, A, 62 if sym else 63)))
    fs = ["leaf1:a=" + write("l1a.pcap", a), "leaf2:b=" + write("l2b.pcap", b)]
    return fs + (["leaf1:up=" + write("l1u.pcap", u)] if uplink else [])


def fwd_path(r):
    g = r.groups[0]
    return [names(r, j) for j in g.js if j.dir == 0][0]


r = run(evpn(), names={"9.9.9.1": "leaf1", "9.9.9.2": "leaf2"})
check("EVPN symmetric: one device per leaf", fwd_path(r) == ["10.1.1.10", "leaf1", "leaf2", "10.1.2.20"], fwd_path(r))
check("EVPN symmetric: VXLAN shown between the leaves", any(l[4] for l in r.groups[0].graph["links"]), r.groups[0].graph["links"])
r = run(evpn())
check("EVPN symmetric: unnamed leaves are told apart", len(set(fwd_path(r))) == 4 and "anycast GW @ 9.9.9.1" in fwd_path(r), fwd_path(r))
r = run(evpn(uplink=False))
check("EVPN without an uplink capture: split by host", len(set(fwd_path(r))) == 4 and "anycast GW @ leaf2" in fwd_path(r), fwd_path(r))
r = run(evpn(sym=False))
check("EVPN asymmetric: the ingress leaf routes, the egress leaf bridges", len(fwd_path(r)) == 3 and not r.dev.anycast, fwd_path(r))
r = run(ping_case())
check("an ordinary router is not taken for an anycast gateway", not r.dev.anycast)

# --- MPLS L3VPN: CE - PE1 - P - PE2 - CE
def mpls(label, ttl, body, s=True):
    return struct.pack("!I", (label << 12) | (0x100 if s else 0) | ttl) + body


a, b, c, d_ = [], [], [], []
P1a, P1b, Pa, Pb, P2a, P2b = ("00:00:00:03:00:%02x" % k for k in range(1, 7))
for q in range(1, 21):
    t, data = 200 + q * .2, struct.pack("!I", q) * 10
    pk = lambda ttl: ip("10.1.1.10", "10.2.2.20", 1, icmp(8, 7, q, data), ttl, q)
    a.append((t, eth(A, P1a, pk(64))))
    b.append((t + .0001, eth(P1b, Pa, mpls(16, 63, mpls(100, 63, pk(63)), False), 0x8847)))
    c.append((t + .0002, eth(Pb, P2a, mpls(100, 62, pk(63)), 0x8847)))
    d_.append((t + .0003, eth(P2b, Bm, pk(61))))
r = run(["ce1:a=" + write("m1.pcap", a), "pe1:b=" + write("m2.pcap", b), "p:c=" + write("m3.pcap", c), "pe2:d=" + write("m4.pcap", d_)])
j = r.journeys[0]
check("MPLS: label stack decoded", (j.obs[1].tun, j.obs[1].vni, j.obs[1].src) == ("MPLS", 16, "10.1.1.10"), (j.obs[1].tun, j.obs[1].vni))
check("MPLS: PE1, P and PE2 are three routers", len(set(names(r, j)[1:4])) == 3 and all(n.startswith("hop") for n in names(r, j)[1:4]), names(r, j))
pw = eth(P1b, Pa, mpls(200, 64, b"\0\0\0\0" + eth(A, Bm, pk(64))), 0x8847)
o = pp.decode(1, 0, len(pw), pw, 1)
check("MPLS pseudowire with control word", (o.smac, o.src, o.tun) == (A, "10.1.1.10", "MPLS"), (o.smac, o.src))

# --- other encapsulations
inner = ip("10.1.1.10", "10.1.2.20", 1, icmp(8, 1, 1, b"abcd" * 4))
o = pp.decode(1, 0, 99, eth(A, Bm, ip("9.0.0.1", "9.0.0.2", 4, inner)), 1)
check("IPIP", (o.tun, o.osrc, o.src, o.proto) == ("IPIP", "9.0.0.1", "10.1.1.10", "ICMP"), (o.tun, o.src))
o = pp.decode(1, 0, 99, eth(A, Bm, struct.pack("!BBHHH", 0x11, 0, 7, len(inner) + 2, 0x21) + inner, 0x8864), 1)
check("PPPoE", (o.src, o.proto) == ("10.1.1.10", "ICMP"), (o.src, o.proto))
o = pp.decode(1, 0, 99, vx("9.9.9.1", "9.9.9.2", inner, 77, port=4790, gpe=True)[:-len(inner)] + inner, 1)
o = pp.decode(1, 0, 99, eth(A, Bm, ip("9.9.9.1", "9.9.9.2", 17, udp(1, 4790, struct.pack("!II", 0x0C000001, 77 << 8) + inner))), 1)
check("VXLAN-GPE carrying IPv4", (o.tun, o.vni, o.src) == ("VXLAN-GPE", 77, "10.1.1.10"), (o.tun, o.vni, o.src))
wl = struct.pack("<BBHI", 0, 0, 8, 0) + bytes([0x88, 0x01]) + bytes(2) + mac(GWM) + mac(A) + mac(Bm) + bytes(2) + bytes(2) \
    + b"\xaa\xaa\x03\x00\x00\x00\x08\x00" + inner
o = pp.decode(1, 0, len(wl), wl, 127)
check("802.11 QoS data frame (to DS)", (o.smac, o.dmac, o.src) == (A, Bm, "10.1.1.10"), (o.smac, o.dmac, o.src))
o = pp.decode(1, 0, len(wl), wl[:9] + bytes([wl[9] | 0x40]) + wl[10:], 127)
check("802.11 encrypted frame is left undecoded", o.proto is None)


def erspan(sid, frame, t3=False):
    if t3:
        hdr, et = struct.pack("!IIHH", (2 << 28) | sid, 0, 0, 0), 0x22EB
    else:
        hdr, et = struct.pack("!II", (1 << 28) | sid, 0), 0x88BE
    return eth("00:00:00:09:00:01", "00:00:00:09:00:02", ip("9.9.9.9", "9.9.9.10", 47, struct.pack("!HHI", 0x1000, et, 1) + hdr + frame))


fs = ping_case()
col = []
for k, f in enumerate(fs):
    for no, t, orig, d, link in pp.read_capture(f):
        col.append((t / 1e9 - (0.5 if k else 0), erspan(k + 1, d, t3=k == 1)))
r = run([write("collector.pcap", col)])
check("ERSPAN II and III: one capture point per session", sorted(p.label for p in r.points) == ["collector span 9.9.9.9/1", "collector span 9.9.9.9/2"], [p.label for p in r.points])
check("ERSPAN: the mirrored traffic is analysed as if captured there", not r.findings and len(r.convs) == 1 and len(r.journeys[3].obs) == 2, r.findings)

# --- command line
def cli(*a):
    o, e = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
        rc = pp.main(list(a))
    return rc, o.getvalue(), e.getvalue()


def data_of(path):
    s = open(path, encoding="utf-8").read()
    return s, json.loads(re.search(r'<script type="application/json" id="data">(.*?)</script>', s, re.S).group(1))


fs = ping_case(drop=(10, 11, 12, 13))
html = os.path.join(TMP, "o.html")
rc, out, err = cli("h1:in=" + fs[0], "h2:out=" + fs[1], "-o", html, "--name", "20.0.0.9=</script><b>x", "--no-tshark")
s, d = data_of(html)
check("command succeeds", rc == 0, err)
check("HTML in a name is harmless", "</script><b>x" not in s and any(x["name"] == "</script><b>x" for x in d["devs"]))
check("no external references", not re.search(r'(?:src|href)=|https?://(?!www\.w3\.org)', re.sub(r'<script type="application/json".*?</script>', "", s, flags=re.S)))
check("lost packets are flagged", sum("lost" in x[4] for x in d["js"]) == 4)
q = write("q.pcap", [(1, eth(CL, SV, ip("1.1.1.1", "2.2.2.2", 6, tcp(1, 80, 1, 1, 24, b"GET /a?token=SECRET HTTP/1.1\r\nHost: h\r\nCookie: SECRET\r\n\r\n"))))])
rc, out, err = cli(q, "-o", html)
check("query strings and payload are not stored", rc == 0 and "SECRET" not in open(html, encoding="utf-8").read())
rc, out, err = cli(fs[0], fs[1], "-o", html, "--max-packets", "5", "--no-tshark", "--ip", "10.0.0.1")
check("packet cap and filter", rc == 0 and "change with --max-packets" in out or len(data_of(html)[1]["js"]) == data_of(html)[1]["groups"][0]["n"], out[-200:])
check("missing file is an error", cli("nai.pcap")[0] == 2)
check("non-pcap file is an error", cli(os.path.join(HERE, "run_tests.py"))[0] == 2)

# --- packet comments (pcapng options)
def block(e, ty, body):
    body += b"\0" * (-len(body) % 4)
    n = struct.pack(e + "I", len(body) + 12)
    return struct.pack(e + "I", ty) + n + body + n


def opts(e, *kv):
    return b"".join(struct.pack(e + "HH", k, len(v)) + v + b"\0" * (-len(v) % 4) for k, v in kv) + struct.pack(e + "HH", 0, 0)


def ng(name, pkts, e="<", obsolete=False):
    out = block(e, 0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1) + opts(e, (1, b"taken during the change window")))
    out += block(e, 1, struct.pack(e + "HHI", 1, 0, 0) + opts(e, (3, b"uplink to core"), (9, b"\x06")))
    for t, d, *c in pkts:
        us, o = int(round(t * 1e6)), opts(e, *[(1, x.encode()) for x in c]) if c else b""
        head = struct.pack(e + "HHIIII", 0, 0, us >> 32, us & 0xFFFFFFFF, len(d), len(d)) if obsolete else struct.pack(e + "IIIII", 0, us >> 32, us & 0xFFFFFFFF, len(d), len(d))
        out += block(e, 2 if obsolete else 6, head + d + b"\0" * (-len(d) % 4) + o)
    p = os.path.join(TMP, name)
    with open(p, "wb") as f:
        f.write(out)
    return p


def html_data(argv):
    out = os.path.join(TMP, "o.html")
    with contextlib.redirect_stdout(io.StringIO()) as so, contextlib.redirect_stderr(io.StringIO()):
        rc = pp.main(argv + ["-o", out])
    with open(out, encoding="utf-8") as f:
        return rc, json.loads(re.search(r'id="data">(.*?)</script>', f.read(), re.S).group(1)), so.getvalue()


ec = lambda q, ty=8: eth(CL, SV, ip("10.0.0.1", "10.0.0.2", 1, icmp(ty, 7, q, b"x" * 33)))
CAPPT = "CAPPT UplinkRcvKernel HEADLEN 400 VLAN 1034 SEGS 1 [ 98 ]"
for e, old in (("<", False), (">", False), ("<", True)):
    p = ng("note.pcapng", [(1000, ec(1), CAPPT, "look here </script><b>日本語"), (1000.2, ec(2), CAPPT), (1000.3, b"\0" * 9, "odd frame"),
                           (1000.4, ec(3)), (1000.4001, ec(3), "second copy")], e, old)
    rc, d, txt = html_data([p, "--no-tshark"])
    got = [(c[0] >= 0, c[3], c[4]) for c in d["comments"]]
    check("packet comments are kept (%s%s)" % (e, " old block" if old else ""), sorted(got) == [
        (False, 3, "odd frame"), (True, 1, "look here </script><b>日本語"), (True, 4, "second copy")], got)
check("pktcap-uw metadata stays with its packet", [d["strs"][x] for x in d["js"][0][8][0][18]][0] == CAPPT)
check("file and interface comments", d["points"][0]["about"] == ["File comment: taken during the change window", "Interface 0 description: uplink to core"], d["points"][0]["about"])
check("comments in the text report", "note frame 1: look here" in txt and "CAPPT" not in txt, txt)
check("tshark expert notes survive next to a comment", pp.experts("CAPPT a 1, x,This frame is a retransmission", ["CAPPT a 1, x"]) == "This frame is a retransmission")
rc, d, _ = html_data([ng("many.pcapng", [(1000 + q / 10, ec(q), "keep me") if q == 1500 else (1000 + q / 10, ec(q)) for q in range(1, 3000)]), "--no-tshark", "--max-packets", "300"])
check("a commented packet is kept when packets are sampled", any(c[4] == "keep me" for c in d["comments"]) and len(d["js"]) < 400, len(d["js"]))
r = run([write("v6.pcap", [(1000, eth(CL, SV, struct.pack("!IHBB", 6 << 28, 12, 17, 9) + bytes.fromhex("3001051acafe") + b"\0" * 9 + b"\1" + bytes.fromhex("3001051acafe") + b"\0" * 9 + b"\2" + udp(5, 6, b"abcd"), 0x86DD))])])
check("IPv6 address that starts with three digits", r.groups[0].key[0] == "UDP")


# --- TCP figures
def talk(name, think=0.01, mss=(1460, 1460), zero=0.0, hole=False, srv=SV, dport=80, n=5, clamp=None):
    """client -[a]- FW -[b]- server; 1 ms client side, 4 ms server side."""
    a, b, t, sp = [], [], 1000.0, 40000
    def go(d, seq, ack, fl, data=b"", win=1000, m=None, at=None, upto="b"):
        def seg(v):
            o = b"" if m is None else b"\x02\x04" + struct.pack("!H", v)
            p = (sp, dport) if d == 0 else (dport, sp)
            return struct.pack("!HHIIBBHHH", *p, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, (20 + len(o)) // 4 << 4, fl, win, 0, 0) + o + data
        fa = eth(CL, FWI, ip("10.0.0.1", "20.0.0.9", 6, seg(m), 64)) if d == 0 else eth(FWI, CL, ip("20.0.0.9", "10.0.0.1", 6, seg(m), 63))
        fb = eth(FWO, srv, ip("10.0.0.1", "20.0.0.9", 6, seg(clamp or m), 63)) if d == 0 else eth(srv, FWO, ip("20.0.0.9", "10.0.0.1", 6, seg(m), 64))
        a.append((at + (0 if d == 0 else .0001), fa)) if d == 0 or upto == "b" else None
        b.append((at + (.0001 if d == 0 else 0), fb))
    go(0, 0xFFFFFF00, 0, 2, m=mss[0], at=t)
    go(1, 5000, 0xFFFFFF01, 18, m=mss[1], at=t + .004)
    go(0, 0xFFFFFF01, 5001, 16, at=t + .005)
    t, cs, ss = t + .01, 0xFFFFFF01, 5001
    for q in range(n):
        go(0, cs, ss, 24, b"Q" * 200 + bytes([q]), at=t)
        cs += 201
        if hole:
            break
        go(1, ss, cs, 24, b"R" * 300 + bytes([q]), at=t + .004 + think)
        ss += 301
        go(0, cs, ss, 16, at=t + .005 + think, win=0 if zero and q == 1 else 1000)
        if zero and q == 1:
            go(0, cs, ss, 16, at=t + .005 + think + zero, win=900)
        t += .05 + think + zero
    if hole:
        for q, dt in enumerate((.01, .3, .9, 2.0)):
            go(1, ss, cs, 24, b"B" * 1400, at=t + dt, upto="s")
        go(0, cs, ss, 16, at=t + 1.5)
    return [write(name + "-a.pcap", a), write(name + "-b.pcap", b)]


r = run(talk("ok"))
s = r.groups[0].tcp[0]
w = pp.statistics.median(x for x, _ in s["waits"]) / 1e6
check("tcp: network and server time are separated", abs(s["rs"] / 1e6 - 3.9) < .2 and abs(s["rc"] / 1e6 - 1) < .3 and abs(w - 10) < .3 and len(s["waits"]) == 5, (s["rs"], s["rc"], w))
check("tcp: healthy connection has no findings", not r.findings, r.findings)
r = run(talk("slow", think=2.5))
check("tcp: slow server found", titles(r, "server") == ["Slow server response × 5 (max 2.50 s)"], r.findings)
r = run(talk("zero", zero=.8))
check("tcp: zero window with its duration", len(titles(r, "zerowin")) == 1 and any("0.800 s" in x["detail"] for x in r.findings), r.findings)
r = run(talk("clamp", clamp=1360))
check("tcp: MSS rewritten", titles(r, "mss") == ["MSS rewritten on the way: 1460 → 1360 (forward)"], r.findings)
r = run(talk("hole", hole=True))
check("tcp: MTU black hole", titles(r, "mtu") == ["Possible MTU black hole (return)"], [x["title"] for x in r.findings])

# --- comparison with a good run
def page(argv):
    rc, d, txt = html_data(argv + ["--no-tshark"])
    return d, txt


ok, bad = talk("g"), talk("p", think=.2, srv="00:00:00:00:00:77", dport=80)
d, txt = page(["h1:a=" + bad[0], "h2:b=" + bad[1], "--good", "h1:a=" + ok[0], "--good", "h2:b=" + ok[1]])
x = d["cmp"]["diffs"]
check("compare: server moved and got slower", any("slower: Server response" in y["title"] and "Forward path" not in y["title"] or "Server response" in y["detail"] for y in x)
      and any(y["title"] == "20.0.0.9 is held by another MAC" for y in x), x)
d, _ = page(["h1:a=" + ok[0], "h2:b=" + ok[1], "--good", "h1:a=" + ok[0], "--good", "h2:b=" + ok[1]])
check("compare: a run does not differ from itself", d["cmp"]["diffs"] == [] and d["cmp"]["pairs"][0][:2] == [0, 0], d["cmp"]["diffs"])
bad = ping_case(drop=(10, 11, 12))
os.rename(bad[0], bad[0] + "x.pcap"), os.rename(bad[1], bad[1] + "x.pcap")
bad, ok = [b + "x.pcap" for b in bad], ping_case()
d, txt = page(["a=" + bad[0], "b=" + bad[1], "--good", "a=" + ok[0], "--good", "b=" + ok[1]])
check("compare: new loss", d["cmp"]["diffs"][0]["sev"] == "high" and "Lost on the way" in d["cmp"]["diffs"][0]["title"] and "Differences from the good run (1)" in txt, d["cmp"]["diffs"])
d, _ = page([bad[0], "--good", ok[1]])
check("compare: one file each is the same point", [p["label"] for p in d["points"]] == [p["label"] for p in d["good"]["points"]])

# --- problem packets as pcapng
cutf = os.path.join(TMP, "cut.pcapng")
long = ping_case(drop=(20, 21), skew=.5)
note = ng("n.pcapng", [(1000 + q / 5, ec(q), *(["mine"] if q == 20 else [])) for q in range(1, 41)] + [(1000 + q / 5 + .001, eth(SV, CL, ip("10.0.0.2", "10.0.0.1", 1, icmp(0, 7, q, b"x" * 33)))) for q in range(1, 41) if q not in (20, 21, 22)])
rc, d, txt = html_data(["fw:in=" + long[0], "srv:out=" + long[1], "--no-tshark", "--extract", cutf, "--around", "1"])
about, got = [], []
for x in pp.read_capture(cutf, about):
    got.append(x)
orig = {x[3]: x for p in long for x in pp.read_capture(p)}
check("extract: original bytes and times", 20 < len(got) < 60 and all(orig[x[3]][1] == x[1] and orig[x[3]][2] == x[2] for x in got), len(got))
check("extract: findings as comments", sum("2 packets disappear" in "".join(x[5] or ()) for x in got) == 2 and any("2 packets disappear" in a for a in about), about)
check("extract: interfaces are the capture points", any("in.pcap, clock" in a for a in about) and any("out.pcap, clock" in a for a in about), about)
if pp.shutil.which("tshark"):
    with open(cutf, "rb") as fh:
        q = subprocess.run(["tshark", "-n", "-r", "-", "-T", "fields", "-e", "frame.interface_name"], stdin=fh, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    check("extract: tshark reads it", q.returncode == 0 and set(q.stdout.split("\n")) == {"fw in", "srv out", ""}, q.stderr)
html_data([note, "--no-tshark", "--extract", cutf])
check("extract: existing comments stay", any("mine" in (x[5] or ()) and len(x[5]) >= 2 for x in pp.read_capture(cutf)))
os.unlink(cutf)
ok = ping_case()
rc, d, txt = html_data([ok[0], ok[1], "--no-tshark", "--extract", cutf])
check("extract: nothing to write when healthy", not os.path.exists(cutf) and "No findings, so" in txt)
with contextlib.redirect_stderr(io.StringIO()) as se:
    check("extract: refused with --anonymize, or onto an input", pp.main([ok[0], "--extract", cutf, "--anonymize"]) == 2 and pp.main([ok[0], "--extract", ok[0]]) == 2)

# --- outputs never replace an input
def refused(argv, *keep):
    """main() stops with an error and every file in keep is byte for byte the same."""
    was = [open(p, "rb").read() for p in keep]
    err = io.StringIO()
    with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
        rc = pp.main(argv + ["--no-tshark"])
    return rc == 2 and "file" in err.getvalue() and was == [open(p, "rb").read() for p in keep]


gd = tempfile.mkdtemp(dir=TMP)
ga, gb, gn = (os.path.join(gd, x) for x in ("a.pcap", "b.pcap", "names.txt"))
shutil.copy(ok[0], ga)
shutil.copy(ok[1], gb)
with open(gn, "w") as fh:
    fh.write("10.0.0.1 host\n")
gl, gh, gk = os.path.join(gd, "link.html"), os.path.join(gd, "hard.html"), os.path.join(gd, "k.html")
os.symlink(ga, gl)
os.link(ga, gh)
shutil.copy(ga, gk + ".key.txt")
check("-o onto an input is refused", refused([ga, "-o", ga], ga))
check("-o onto a labelled input is refused", refused(["fw:in=" + ga, "-o", ga], ga))
check("-o onto a file of an input directory is refused", refused([gd, "-o", gb], gb))
check("-o onto a --good file is refused", refused([ga, "--good", gb, "-o", gb], gb))
check("-o onto the --names file is refused", refused([ga, "--names", gn, "-o", gn], gn))
check("-o onto an input through a link is refused", refused([ga, "-o", gl], ga) and refused([ga, "-o", gh], ga))
check("--anonymize key onto an input is refused", refused([gk + ".key.txt", "--anonymize", "-o", gk], gk + ".key.txt"))
check("--extract onto an input is refused", refused([ga, "--extract", ga, "-o", gk], ga))
check("-o and --extract on one file is refused", refused([ga, "--extract", gk, "-o", gk]))
was = open(ga, "rb").read(), open(gb, "rb").read()
with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
    rcs = [pp.main([ga, "--good", gb, "--no-tshark", "-o", gk]) for _ in range(2)]
check("a normal run, and a rerun onto its own page, leave the inputs alone", rcs == [0, 0] and was == (open(ga, "rb").read(), open(gb, "rb").read()), rcs)

# --- anonymizing
req = b"GET /secret/customer?token=1 HTTP/1.1\r\nHost: corp.example\r\n\r\n"
pk = [(1000 + q / 10, eth(CL, "00:50:56:00:00:01", ip("10.20.0.11", "8.8.4.4", 6, tcp(1234, 80, 1 + q * 100, 1, 24, req)))) for q in range(3)]
pk += [(1001, eth(CL, SV, struct.pack("!IHBB", 6 << 28, 12, 17, 9) + bytes.fromhex("3001051acafe") + b"\0" * 9 + b"\1" + bytes.fromhex("3001051acafe") + b"\0" * 9 + b"\2" + udp(5, 6, b"abcd"), 0x86DD))]
p = ng("acme-esx1-vmnic1.pcapng", [(t, x, "ask Tanaka") for t, x in pk])
out = os.path.join(TMP, "o.html")
rc, d, txt = html_data(["acmehost:acmenic=" + p, "--anonymize", "--name", "10.20.0.11=acme-web"])
with open(out, encoding="utf-8") as fh:
    whole = re.search(r'id="data">(.*?)</script>', fh.read(), re.S).group(1) + txt
leaks = [x for x in ("10.20.0.11", "8.8.4.4", "3001:51a", "acme", "Tanaka", "secret", "customer", "corp", "50:56:00:00:01", "change window") if x in whole]
check("anonymize: nothing original is left", not leaks, leaks)
check("anonymize: structure stays", d["devs"][0]["name"] == "device-1" and any("GET" in x for x in d["strs"]) and any("198.18.0.1" in g["title"] for g in d["groups"]), [g["title"] for g in d["groups"]])
with open(out + ".key.txt", encoding="utf-8") as fh:
    k = fh.read()
check("anonymize: private key file", "\t10.20.0.11\n" in k and "device-1\tacme-web" in k and os.stat(out + ".key.txt").st_mode & 0o77 == 0, k)
a = pp.Anon()
check("anonymize: subnets stay together", a.text("10.1.1.5 10.1.1.9 10.1.2.5 224.0.0.5 10.1.1.255").split() == ["10.0.0.1", "10.0.0.2", "10.0.1.1", "224.0.0.5", "10.0.0.255"], a.ip)

# --- TLS, DNS, BGP, BFD
def flow(name, steps, dport, sp=41000, cl="10.0.0.1", sv="10.0.0.2", hello=True, tail=0.0):
    """One TCP connection seen at one point. steps: (time, direction, payload or "FIN" / "RST")."""
    pk, sq = [], [101, 501]
    ports = ((sp, dport), (dport, sp))
    def put(t, d, fl, data=b""):
        a, b, m, n = (cl, sv, CL, SV) if d == 0 else (sv, cl, SV, CL)
        pk.append((1000 + t, eth(m, n, ip(a, b, 6, tcp(*ports[d], sq[d], sq[1 - d], fl, data, int(t * 1000))))))
        sq[d] += len(data) + (fl & 3 > 0)
    if hello:
        sq = [100, 500]
        put(0, 0, 2), put(.001, 1, 18), put(.002, 0, 16)
    for t, d, x in steps:
        put(t, d, 17 if x == "FIN" else 20 if x == "RST" else 24, b"" if isinstance(x, str) else x)
    return pk


def chello(name=b"shop.corp.example", pad=0):
    sni = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    ext = struct.pack("!HH", 21, pad) + b"\0" * pad + sni
    b = b"\3\3" + bytes(32) + b"\0" + struct.pack("!H", 2) + b"\x13\1" + b"\1\0" + struct.pack("!H", len(ext)) + ext
    return rec(22, b"\1" + struct.pack("!I", len(b))[1:] + b)


rec = lambda ty, b: struct.pack("!BHH", ty, 0x303, len(b)) + b
SHELLO, ENC = rec(22, b"\2\0\0\x46" + bytes(70)), lambda n: rec(23, b"\x99" * n)
GOODTLS = [(.01, 0, chello()), (.02, 1, SHELLO + ENC(900)), (.03, 0, ENC(53)), (.04, 0, ENC(200)), (.05, 1, ENC(300)), (.06, 0, ENC(19)), (.07, 0, "FIN"), (.08, 1, "FIN")]


def tls(steps, extra=()):
    r = run([write("tls.pcap", flow("t", steps, 443) + list(extra))])
    return [x for x in r.findings if x["kind"] == "tls"]


later = [(1009, eth(CL, SV, ip("10.0.0.1", "10.0.0.2", 1, icmp(8, 7, 1, b"abcd"))))]
check("tls: a good handshake, closed with an encrypted alert", tls(GOODTLS) == [])
x = tls([(.01, 0, chello(pad=300)), (.02, 1, rec(21, b"\2\x28")), (.03, 1, "FIN")])
check("tls: alert, with the server name behind a long extension", len(x) == 1 and "handshake failure × 1 (alert from the server)" in x[0]["title"] and "shop.corp.example" in x[0]["detail"], x)
x = tls([(.01, 0, chello()), (.02, 1, SHELLO + ENC(900)), (.03, 0, rec(20, b"\1") ), (.04, 0, ENC(19)), (.05, 0, "FIN")])
check("tls: 1.3 client refuses", [y["title"] for y in x] == ["TLS handshake refused by the client × 1"], x)
x = tls([(.01, 0, chello()), (.02, 1, b"HTTP/1.1 400 Bad Request\r\n\r\n"), (.03, 1, "FIN")])
check("tls: plain HTTP server", [y["title"] for y in x] == ["The server does not speak TLS on this port × 1"], x)
x = tls([(.01, 0, chello()), (.02, 1, "RST")])
check("tls: reset after the ClientHello", len(x) == 1 and "cut off by the server after the ClientHello" in x[0]["title"], x)
x = tls([(.01, 0, chello()), (.02, 1, b""), (8, 0, "FIN")], later)
check("tls: ClientHello not answered", len(x) == 1 and "ClientHello not answered" in x[0]["title"], x)
x = tls([(.01, 0, chello()), (.02, 1, SHELLO + rec(22, bytes(900))), (.03, 0, rec(22, b"\x10" + bytes(60)) + rec(20, b"\1") + rec(22, b"\x99" * 40)), (.04, 1, rec(20, b"\1") + rec(22, b"\x99" * 40)), (.05, 0, ENC(80)), (.06, 1, "RST")])
check("tls: 1.2 finished, then reset, is not a handshake failure", x == [], x)
for k in range(len(chello())):                           # no crash wherever it is cut
    pp.decode(1, 0, 999, eth(CL, SV, ip("1.1.1.1", "2.2.2.2", 6, tcp(1, 443, 1, 1, 24, chello()[:k]))), 1)


def dns(t, i, name, rc=None, ty=1, port=5353 + 40000):
    q = struct.pack("!HBBHHHH", i, 1 if rc is None else 0x81, 0 if rc is None else 0x80 | rc, 1, int(rc == 0), 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack("!HH", ty, 1)
    a = ("10.0.0.1", "10.0.0.53") if rc is None else ("10.0.0.53", "10.0.0.1")
    return (1000 + t, eth(CL if rc is None else SV, SV if rc is None else CL, ip(*a, 17, udp(*((port, 53) if rc is None else (53, port)), q), 64, int(t * 1000) & 0xFFFF)))


def ask(*qs):
    return [dns(k * .1 + d, k + 1, n, None if d == 0 else rc) for k, (n, rc) in enumerate(qs) for d in ((0, .01) if rc is not None else (0,))]


r = run([write("dns.pcap", ask(("app.corp.local", 3), ("app", 3), ("app.lab.local", 0), ("gone.example", 3), ("4.3.2.1.in-addr.arpa", 3), ("x.example", 2), ("y.example", 5)))])
t = {x["title"]: x for x in r.findings if x["kind"] == "dns"}
check("dns: real failures and normal misses are told apart", set(t) == {"DNS NXDOMAIN × 1", "DNS NXDOMAIN × 3 (reverse lookups or search suffixes)", "DNS SERVFAIL × 1", "DNS REFUSED × 1"}
      and "gone.example" in t["DNS NXDOMAIN × 1"]["detail"] and t["DNS NXDOMAIN × 3 (reverse lookups or search suffixes)"]["sev"] == "low", t)
r = run([write("dns.pcap", ask(("a.example", 0), ("b.example", None), ("c.example", 0)) + [dns(9, 99, "z.example")])])
check("dns: an answer to another query does not count", any("1 unanswered" in x["title"] for x in r.findings), r.findings)

bgp = lambda ty, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), ty) + b
OPEN = bgp(1, b"\4" + struct.pack("!HH", 65001, 9) + bytes(5))
s1 = [(.01, 0, OPEN), (.02, 1, OPEN + bgp(4)), (.03, 0, bgp(4)), (3, 0, bgp(4)), (3.1, 1, bgp(4)), (6, 0, bgp(4)), (9, 0, bgp(4)), (12.1, 0, bgp(3, b"\4\0")), (12.2, 0, "FIN")]
s2 = [(15.01, 1, OPEN), (15.02, 0, OPEN + bgp(4)), (15.03, 1, bgp(4)), (18, 1, bgp(4))]
r = run([write("bgp.pcap", flow("b", s1, 179) + [(t + (15 if t < 1001 and k < 3 else 0), d) for k, (t, d) in enumerate(flow("b2", s2, 179, sp=41001))])])
x = [x for x in r.findings if x["kind"] == "bgp"]
check("bgp: hold timer, and when the session came back", len(x) == 1 and x[0]["title"] == "BGP session closed: Hold Timer Expired (sent by 10.0.0.1)" and "9.0 s earlier" in x[0]["detail"]
      and "Established 2.9 s later" in x[0]["detail"], x)
check("bgp: keepalives are not requests to a server", not titles(r, "server"), r.findings)


def bfd(t, d, st, diag=0, my=None):
    a = [("10.0.0.1", "10.0.0.2", CL, SV), ("10.0.0.2", "10.0.0.1", SV, CL)][d]
    b = struct.pack("!BBBBIIIII", 32 | diag, st << 6, 3, 24, my or d + 1, 2 - d, 300000, 300000, 0)
    return (1000 + t, eth(a[2], a[3], ip(a[0], a[1], 17, udp(49152 + d, 3784, b), 255, int(t * 1000) & 0xFFFF)))


def sess(pk):
    r = run([write("bfd.pcap", pk)])
    return [x for x in r.findings if x["kind"] == "bfd"]


up = lambda d, a, b, **k: [bfd(a + q * .3 + d * .1, d, 3, **k) for q in range(int((b - a) / .3))]
check("bfd: a healthy session, and two in parallel", sess(up(0, 0, 9) + up(1, 0, 9)) == [] and sess(up(0, 0, 9) + up(0, .05, 9, my=77) + up(1, 0, 9)) == [])
x = sess(up(0, 0, 3) + up(1, 0, 2.1) + [bfd(3.05, 0, 1, 1)] + [bfd(3.3 + q, 0, 1, 1) for q in range(3)] + [bfd(6.5, 1, 1), bfd(6.6, 0, 2), bfd(6.7, 1, 3)] + up(0, 6.8, 9) + up(1, 6.9, 9))
check("bfd: detection time expired", len(x) == 1 and "Control Detection Time Expired" in x[0]["title"] and "detection time 0.90 s" in x[0]["detail"] and "still sending" not in x[0]["detail"] and "Up again after 3." in x[0]["detail"], x)
x = sess(up(0, 0, 9) + up(1, 0, 3) + [(1009, later[0][1])])
check("bfd: one side falls silent", len(x) == 1 and x[0]["title"].startswith("BFD packets from 10.0.0.2 stop"), x)
x = sess([bfd(q, 0, 1) for q in range(8)])
check("bfd: never up", len(x) == 1 and "never up" in x[0]["title"] and "Nothing from 10.0.0.2" in x[0]["detail"], x)

# --- time range
span = write("span.pcap", [(1767225590 + q, eth(CL, SV, ip("10.0.0.1", "10.0.0.2", 1, icmp(8, 7, q, b"%4d" % q)))) for q in range(60)])   # 2025-12-31 23:59:50 UTC


def cut_to(*a):
    rc, d, txt = html_data([span, "--no-tshark", "--tz=+00:00", *a])
    return rc, [d["js"][0][8][0][1], d["js"][-1][8][0][1]], d


def error(argv):
    with contextlib.redirect_stderr(io.StringIO()) as e, contextlib.redirect_stdout(io.StringIO()):
        return pp.main(argv + ["--no-tshark", "-o", os.path.join(TMP, "never.html")]), e.getvalue()


check("range: seconds from the start; frame numbers stay", cut_to("--from", "10", "--to", "20")[1] == [11, 21])
check("range: times of day across midnight", cut_to("--from", "23:59:55", "--to", "0:00:05")[1] == [6, 16], cut_to("--from", "23:59:55", "--to", "0:00:05")[1])
check("range: date and time", cut_to("--from", "2026-01-01 00:00:10.5")[1] == [22, 60])
rc, x, d = cut_to("--tz=+09:00", "--from", "9:00", "--to", "09:00:09")
check("range: time zone, and the note in the page", x == [11, 20] and d["tz"] == 540 and any("from 2026-01-01 09:00:00 to 2026-01-01 09:00:09 was analyzed: 10 of 60 packets" in n for n in d["notes"]), (x, d["tz"], d["notes"]))
rc, e = error([span, "--tz=+00:00", "--to", "23:00"])
check("range: nothing in it tells what there is", rc == 2 and "run from 2025-12-31 23:59:50 to 2026-01-01 00:00:49" in e and "skipped" not in e, e)
odd = ng("odd.pcapng", [(3e12, ec(1)), (3e12 + 2, ec(2)), (3e12 - 1, ec(3))])
check("range: impossible dates do not stop it", all(html_data([odd, "--no-tshark", *a])[0] == 0 for a in ([], ["--from", "0", "--to", "9"])) and len(html_data([odd, "--no-tshark", "--from", "0"])[1]["js"]) == 3)
check("range: a time of day with impossible dates", error([odd, "--from", "10:00"])[0] == 2)
check("range: bad values", all(error([span, *a])[0] == 2 for a in (["--from", "25:00"], ["--from", "noon"], ["--from", "20", "--to", "10"], ["--tz", "JST", "--from", "1"], ["--from", "2026-13-01 10:00"])))
if pp.shutil.which("tshark"):
    d = html_data([span, "--from", "30", "--to", "31"])[1]
    check("range: tshark details go to the right packets", d["tshark"] and [("seq=%d/" % q) in d["strs"][x[9]] for q, x in zip((30, 31), d["js"])] == [True, True], d["strs"])
cutf = os.path.join(TMP, "cut2.pcapng")
html_data([span, "--no-tshark", "--from", "30", "--to", "40", "--extract", cutf, "--around", "100"])
check("range: also limits --extract", [x[1] // 10**9 - 1767225590 for x in pp.read_capture(cutf)] == list(range(30, 41)))

# --- names in DNS and TLS are anonymized, relations between them stay
p = write("names.pcap", flow("t", [(.01, 0, chello()), (.02, 1, "RST")], 443) + ask(("shop.corp.example", 3), ("shop.lab.example", 0)))
rc, d, txt = html_data([p, "--anonymize"])
with open(os.path.join(TMP, "o.html"), encoding="utf-8") as fh:
    whole = fh.read().split('id="data">')[1] + txt
with open(os.path.join(TMP, "o.html.key.txt"), encoding="utf-8") as fh:
    k = fh.read()
check("anonymize: DNS and TLS names", not [x for x in ("shop", "corp", "lab.ex") if x in whole] and "\tshop.corp.example\n" in k and "search suffixes" in whole, txt)
check("summary shows names without tshark", any("TLS ClientHello  shop.corp.example" in x for x in html_data([p, "--no-tshark"])[1]["strs"]))
g_ = write("tg.pcap", flow("t", GOODTLS, 443))
d = html_data([write("tb.pcap", flow("t", [(.01, 0, chello()), (.02, 1, "RST")], 443)), "--good", g_, "--no-tshark"])[1]
check("compare: one failed TLS handshake is enough", d["cmp"]["diffs"] and "TLS handshakes failed" in d["cmp"]["diffs"][0]["title"], d["cmp"]["diffs"])
check("compare: no empty rows for sessions", not any(x[0].startswith(("BGP", "DNS")) for x in d["cmp"]["pairs"][0][2]))

# --- upload page
class Srv:
    def __init__(self, *a):
        self.p = subprocess.Popen([sys.executable, os.path.join(TMP, "pp.py"), "--serve", "0", "--no-tshark", *a], stderr=subprocess.PIPE, text=True)
        self.port = int(re.search(r":(\d+)/", self.p.stderr.readline()).group(1))

    def __call__(self, method, path, body=None, head=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        c.request(method, "/" + path, body, {"X-Pcap-Path": "1"} if head is None else head)
        r = c.getresponse()
        self.head = r.headers
        b = r.read()
        c.close()
        return r.status, json.loads(b) if r.headers["Content-Type"].startswith("application/json") else b.decode("utf-8", "replace")

    def analyze(self, files, **q):
        i = self("POST", "job")[1]["id"]
        fs = [dict(x, n=self("POST", "job/%s/file?name=%s" % (i, urllib.parse.quote(n)), b)[1]["n"]) for n, b, x in files]
        st = self("POST", "job/%s/run" % i, json.dumps(dict(q, files=fs)))
        for _ in range(300):
            s = self("GET", "job/" + i)[1]
            if s["state"] in ("done", "failed") or st[0] != 200:
                return i, st, s
            time.sleep(.05)

    def stop(self):
        self.p.terminate()
        self.p.wait(10)
        self.p.stderr.close()


raw = [open(x, "rb").read() for x in ping_case(drop=(10, 11))]
s = Srv("--max-upload", "1")
try:
    code, page = s("GET", "")
    check("report: no form, the sandbox of the upload page blocks them", "<form" not in open(os.path.join(ROOT, "pcappath", "src", "ui.html"), encoding="utf-8").read().replace("No <form>", ""))
    check("serve: upload page", code == 200 and "@@" not in page and "Drop capture files" in page)
    i, st, res = s.analyze([("../../in.pcap", raw[0], {"host": "client", "point": "eth=0"}), ("fw1-out.pcap", raw[1], {})], names="10.0.0.1 my-pc", title="T <1>")
    check("serve: result of two points", res["state"] == "done" and "2 packets disappear" in res["text"], res)
    code, page = s("GET", "r/" + i, head={})
    d = json.loads(re.search(r'id="data">(.*?)</script>', page, re.S).group(1))
    check("serve: labels, names and title", [p["label"] for p in d["points"]] == ["client eth_0", "fw1 out"] and any(x["name"] == "my-pc" for x in d["devs"]) and d["title"] == "T <1>", d["points"])
    check("serve: result is sandboxed", "sandbox allow-scripts" in s.head["Content-Security-Policy"] and "allow-same-origin" not in s.head["Content-Security-Policy"])
    root = next(x for x in (os.path.join(tempfile.gettempdir(), n) for n in os.listdir(tempfile.gettempdir()) if n.startswith("pcap-path-")) if os.path.isdir(os.path.join(x, i)))
    check("serve: captures are deleted after the analysis", sorted(os.listdir(os.path.join(root, i))) == ["names.txt", "result.html"], os.listdir(os.path.join(root, i)))
    i2, _, res = s.analyze([("bad.pcap", raw[0], {}), ("ok.pcap", raw[0], {"good": True})], extract=True)
    check("serve: good run and pcapng", res["state"] == "done" and res["extras"] == ["pcapng"] and "Differences from the good run (0)" in res["text"]
          and s("GET", "r/%s?pcapng" % i2)[0] == 200, res)
    i2, _, res = s.analyze([("bad.pcap", raw[0], {})], extract=True, anonymize=True)
    check("serve: anonymized result with its key", res["extras"] == ["key"] and "10.0.0.1\t" in s("GET", "r/%s?key" % i2)[1] and s("GET", "r/%s?pcapng" % i2)[0] == 404, res)
    i2, _, res = s.analyze([("in.pcap", raw[0], {})], **{"from": "1", "to": "2", "tz": "+09:00", "around": "1", "max-packets": "500"})
    check("serve: time range", res["state"] == "done" and "Only the time range from" in res["text"], res)
    check("serve: bad time or number", [s.analyze([("in.pcap", raw[0], {})], **x)[1][0] for x in ({"from": "--out"}, {"tz": "x"}, {"around": "-1"}, {"max-packets": "1e9"})] == [400] * 4)
    ids = []
    for _ in range(4):
        q = s("POST", "job")[1]["id"]
        n_ = s("POST", "job/%s/file?name=a.pcap" % q, raw[0])[1]["n"]
        ids.append((q, n_))
    for q, n_ in ids:
        s("POST", "job/%s/run" % q, json.dumps({"files": [{"n": n_}]}))
    ahead = [s("GET", "job/" + q)[1]["ahead"] for q, _ in ids]
    check("serve: position in the line", ahead == sorted(ahead) and ahead[-1] >= 1, ahead)
    for q, _ in ids:
        while s("GET", "job/" + q)[1]["state"] not in ("done", "failed"):
            time.sleep(.05)
    check("serve: all in the line get done", {s("GET", "job/" + q)[1]["state"] for q, _ in ids} == {"done"} and s("GET", "job/" + ids[-1][0])[1]["ahead"] == 0)
    t0, got = time.time(), []
    ts = [threading.Thread(target=lambda: got.append(s("GET", "")[0])) for _ in range(100)]
    [x.start() for x in ts], [x.join() for x in ts]
    check("serve: 100 browsers at once", got == [200] * 100 and time.time() - t0 < 5, time.time() - t0)
    check("serve: a good run alone is refused", s.analyze([("ok.pcap", raw[0], {"good": True})])[1][0] == 400)
    check("serve: other sites cannot post", s("POST", "job", head={"Origin": "http://evil.example"})[0] == 403)
    check("serve: deleting a result", s("DELETE", "job/" + i)[0] == 200 and s("GET", "r/" + i)[0] == 404)
    _, _, res = s.analyze([("x.pcap", b"not a capture at all", {})])
    check("serve: a file that is not a capture", res["state"] == "failed" and "not a pcap" in res["text"] and root not in res["text"], res)
    check("serve: options cannot be injected", s.analyze([("a.pcap", raw[0], {"point": "--out"})], ip="--out=/x")[1][0] == 400)
    j = s("POST", "job")[1]["id"]
    check("serve: size limit", s("POST", "job/%s/file?name=a" % j, b"", {"X-Pcap-Path": "1", "Content-Length": "2000000"})[0] == 413)
    check("serve: unknown paths", s("GET", "r/../../etc/passwd")[0] == 404 and s("GET", "job/x")[0] == 404)
finally:
    s.stop()
check("serve: nothing is left behind on stop", not os.path.exists(root))
with open(os.path.join(TMP, "pw"), "w") as f:
    f.write("s3cret\n")
s = Srv("--password-file", os.path.join(TMP, "pw"))
try:
    au = lambda x: {"Authorization": "Basic " + base64.b64encode(x).decode()}
    check("serve: password", [s("GET", "", head=h)[0] for h in ({}, au(b"u:wrong"), {"Authorization": "Basic !"}, au(b"u:s3cret"))] == [401, 401, 401, 200])

    # --- pcap-upload.py
    tool, uw = os.path.join(TMP, "tool"), os.path.join(TMP, "elsewhere")
    os.makedirs(tool), os.makedirs(uw)
    shutil.copy(os.path.join(ROOT, "pcap-upload.py"), tool)

    def up(*a, server=None, pw="s3cret", cwd=TMP, **more):
        env = {k: v for k, v in os.environ.items() if not k.startswith("PCAP_PATH_")}
        r = subprocess.run([sys.executable, os.path.join(tool, "pcap-upload.py"), *(["--server", server or "127.0.0.1:%d" % s.port] if server != "" else []), *a], cwd=cwd, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(env, PYTHONIOENCODING="utf-8", **dict(more, **({"PCAP_PATH_PASSWORD": pw} if pw else {}))))
        return r.returncode, r.stdout.decode(), r.stderr.decode()

    ud = os.path.join(TMP, "up")
    for d_, b in (("one", raw[0]), ("two", raw[1])):
        os.makedirs(os.path.join(ud, d_))
        with open(os.path.join(ud, d_, "same.pcap"), "wb") as f:
            f.write(b)
    ua, ub, us = os.path.join(ud, "one", "same.pcap"), os.path.join(ud, "two", "same.pcap"), os.path.join(TMP, "saved")
    http_get = lambda link: s("GET", link.split("/", 3)[3], head=au(b"u:s3cret"))
    rc, o_, e_ = up("client:eth0=" + ua, "fw1:out=" + ub, "--name", "10.0.0.1=my-pc", "--title", "Case 1", "--extract", "--save", us)
    link = re.search(r"Open in a browser: +(\S+)", o_)
    code, page = http_get(link.group(1)) if link else (0, "")
    d = json.loads(re.search(r'id="data">(.*?)</script>', page, re.S).group(1)) if code == 200 else {}
    check("upload: result, link and labels", rc == 0 and "2 packets disappear" in o_ and "Conversations" not in o_ and [p["label"] for p in d["points"]] == ["client eth0", "fw1 out"]
          and any(x["name"] == "my-pc" for x in d["devs"]) and d["title"] == "Case 1", (rc, o_, e_))
    check("upload: says when the link is for this machine only", "this machine only" in o_ and re.search(r"Open in a browser:  http://127\.0\.0\.1:\d+/r/[\w-]+\n", o_), o_[-300:])
    check("upload: saved files", sorted(os.listdir(us)) == ["Case 1-problems.pcapng", "Case 1.html"], os.listdir(us))
    up(ua, "--title", "Case 1", "--save", us)
    check("upload: saving never overwrites", "Case 1-2.html" in os.listdir(us), os.listdir(us))
    rc, o_, e_ = up("-q", ud, "--good", ua)
    check("upload: quiet prints only the link", rc == 0 and re.match(r"http://127\.0\.0\.1:\d+/r/[\w-]+\n$", o_) and not e_ and http_get(o_.strip())[0] == 200, (rc, o_, e_))
    d = json.loads(re.search(r'id="data">(.*?)</script>', http_get(o_.strip())[1], re.S).group(1))
    check("upload: same file name in two directories, and a good run", [p["label"] for p in d["points"]] == ["one", "two"] and "good" in d, d["points"])
    check("upload: passwords", up(ua, pw="no")[::2] == (1, "error: wrong password\n") and "asks for a password" in up(ua, pw=None)[2] and up(ua, "--password-file", os.path.join(TMP, "pw"), pw=None)[0] == 0)
    ue = os.path.join(ud, "env")
    os.mkdir(ue)
    here = "http://127.0.0.1:%d" % s.port
    with open(os.path.join(ue, ".env"), "w") as f:
        f.write("# settings\nOTHER=x\nexport PCAP_PATH_SERVER=%s   # ours\nPCAP_PATH_PASSWORD='s3cret'\n" % here)
    with open(os.path.join(ue, "bad.env"), "w") as f:
        f.write('PCAP_PATH_SERVER="http://127.0.0.1:1"\r\nPCAP_PATH_PASSWORD=a#b\r\n')
    none, bad_env = dict(server="", pw=None), os.path.join(ue, "bad.env")
    check("upload: no server", "no server given" in up(ua, **none)[2])
    check("upload: .env in the current directory", up(ua, cwd=ue, **none)[0] == 0, up(ua, cwd=ue, **none))
    check("upload: --env-file", up(ua, "--env-file", os.path.join(ue, ".env"), **none)[0] == 0 and "127.0.0.1:1/" in up(ua, "--env-file", bad_env, cwd=ue, **none)[2]
          and "cannot read" in up(ua, "--env-file", "missing", **none)[2])
    check("upload: the environment comes before .env", "wrong password" in up(ua, server="", pw="no", cwd=ue)[2] and up(ua, "--env-file", bad_env, server="", PCAP_PATH_SERVER=here)[0] == 0)
    check("upload: options come before both", up(ua, "--password", "s3cret", "--env-file", bad_env, pw="no")[0] == 0 and "wrong password" in up(ua, "--password", "no", cwd=ue)[2])
    with open(os.path.join(tool, ".env"), "w") as f:
        f.write("PCAP_PATH_SERVER=127.0.0.1:%d\nPCAP_PATH_PASSWORD=s3cret\n" % s.port)
    check("upload: .env next to the script, from another directory", up(ua, cwd=uw, **none)[0] == 0, up(ua, cwd=uw, **none))
    with open(os.path.join(uw, ".env"), "w") as f:
        f.write("OTHER=1\n")
    check("upload: an unrelated .env does not hide it", up(ua, cwd=uw, **none)[0] == 0)
    os.symlink(os.path.join(tool, "pcap-upload.py"), os.path.join(uw, "link.py"))
    r_ = subprocess.run([sys.executable, "link.py", ua], cwd=uw, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={k: v for k, v in os.environ.items() if not k.startswith("PCAP_PATH_")})
    check("upload: .env next to the script, through a symbolic link", r_.returncode == 0, r_.stderr)
    check("upload: its password does not go to another server", "asks for a password" in up(ua, cwd=uw, pw=None)[2])
    with open(os.path.join(uw, ".env"), "w") as f:
        f.write("PCAP_PATH_SERVER=127.0.0.1:1\n")
    check("upload: .env in the current directory comes first", "127.0.0.1:1/" in up(ua, cwd=uw, **none)[2])
    os.remove(os.path.join(tool, ".env"))
    check("upload: password in the address is refused", "do not put the password" in up(ua, server="http://u:s3cret@127.0.0.1:%d" % s.port)[2])
    with open(os.path.join(ud, "x.txt"), "w") as f:
        f.write("no capture")
    check("upload: only captures are sent", "not a pcap" in up(os.path.join(ud, "x.txt"))[2])
    rc, o_, e_ = up(ua, "--from", "9000")
    check("upload: a failed analysis is an error", rc == 1 and "no packets in the time range" in e_ and "/r/" not in o_ + e_, (rc, o_, e_))

    class Front(http.server.BaseHTTPRequestHandler):
        """Something in front of the server: redirects /, and limits the upload size below /small/."""
        def log_message(self, *a):
            pass

        def do_GET(self):
            small = self.path.startswith("/small")
            b = b"const LIMIT=500000000,KEEP=24" if small else b""
            self.send_response(200 if small else 301)
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Location", "https://real.example/")
            self.end_headers()
            self.wfile.write(b)

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            b = json.dumps({"id": "abcdefgh"}).encode()
            self.send_response(200 if self.path.endswith("/job") else 413)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

    fr = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Front)
    threading.Thread(target=fr.serve_forever, daemon=True).start()
    at = "http://127.0.0.1:%d" % fr.server_port
    check("upload: a redirect is reported, not followed", "https://real.example/" in up(ua, server=at)[2])
    check("upload: size limit of a proxy", "client_max_body_size" in up(ua, server=at + "/small")[2], up(ua, server=at + "/small"))
    fr.shutdown()
    fr.server_close()
finally:
    s.stop()

# --- real captures from a Linux lab (tests/linux-lab.sh, several points captured at the same time)
LL = os.path.join(ROOT, "pcap-evidence", "linux-lab")
if os.path.isdir(LL):
    def lab(*f, **kw):
        return run([x.split("=")[0] + "=" + os.path.join(LL, x.split("=")[1]) for x in f], **kw)

    def top(r, proto="ICMP"):
        g = next(g for g in r.groups if g.key[0] == proto and not g.key[2].startswith("8."))
        c = pp.collections.Counter(tuple(names(r, j)) for j in g.js if j.dir == 0)
        return list(c.most_common(1)[0][0])

    r = lab("cl:eth0=routed/cl-eth0.pcap", "r1:e0=routed/r1-e0.pcap", "r1:e1=routed/r1-e1.pcap", "sw:p2=routed/sw-p2.pcap", "r2:e1=routed/r2-e1.pcap")
    t = [x["title"] for x in r.findings]
    check("lab routed: drop inside r2 found after the switch port", "10 packets disappear after sw p2" in t, t)
    check("lab routed: MTU error from r2", any("MTU" in x for x in t) and any("1400" in x["detail"] for x in r.findings if x["kind"] == "icmp"), t)
    check("lab routed: delay added on r2 found", any(x.startswith("Slow between sw p2 → r2 e1") for x in t), t)
    r2 = lab("cl:eth0=routed/cl-eth0.pcap", "r2:e1=routed/r2-e1.pcap", "sw:p2=routed/sw-p2.pcap", names={"10.0.2.1": "r2", "10.0.1.1": "r1"})
    check("lab routed: --name by either interface address", ["r1", "r2"] == [n for n in top(r2) if n in ("r1", "r2")], top(r2))
    check("lab routed: SNAT on r1", ["source", "10.0.1.10", "172.16.0.1"] in [x[2:5] for g in r.groups for x in pp.nat_summary(g)])
    r = lab("leaf1:a=evpn/leaf1-a.pcap", "leaf1:up=evpn/leaf1-upl.pcap", "spine:s2=evpn/spine-s2.pcap", "leaf2:b=evpn/leaf2-b.pcap", names={"9.9.9.1": "leaf1", "9.9.9.2": "leaf2"})
    check("lab EVPN: path through both leaves", top(r) == ["10.1.1.10", "leaf1", "leaf2", "10.1.2.20"], top(r))
    check("lab EVPN: VXLAN drop on leaf2 found", "10 packets disappear after spine s2" in [x["title"] for x in r.findings])
    r = lab("a=evpn/leaf1-a.pcap", "b=evpn/leaf2-b.pcap")
    check("lab EVPN, access ports only: two anycast gateways", len(set(top(r))) == 4 and sum(n.startswith("anycast GW") for n in top(r)) == 2, top(r))
    r = lab("pe1:a=mpls/pe1-a.pcap", "pe1:b=mpls/pe1-b.pcap", "p:b=mpls/p-b.pcap", "pe2:b=mpls/pe2-b.pcap")
    check("lab MPLS: PE1, P, PE2", len(top(r)) == 5 and len(set(top(r))) == 5, top(r))
    if os.path.isdir(os.path.join(LL, "control")):
        two = lambda n: lab("r1:eth0=control/%s-r1.pcap" % n, "r2:eth0=control/%s-r2.pcap" % n)
        r = two("bfd")
        check("lab BFD: loss after r2, and BGP goes with it", any("lost after r2 eth0" in x["detail"] for x in r.findings if x["kind"] == "bfd") and len(titles(r, "bfd")) == 1 and titles(r, "bgp") == ["BGP session closed: Cease (sent by 10.9.0.1)"], titles(r, "bfd") + titles(r, "bgp"))
        check("lab BGP: wrong AS", titles(two("as"), "bgp") == ["BGP session closed: OPEN Message Error / Bad Peer AS (sent by 10.9.0.1) × 3"])
        check("lab BGP: silent end", titles(two("hold"), "bgp") == ["BGP session went quiet and was replaced by a new connection"])
        r = two("kill")
        check("lab BGP: shutdown, then a killed router", sorted(titles(r, "bgp")) == ["BGP session closed without a NOTIFICATION (FIN from 10.9.0.2)", "BGP session closed: Cease / Administrative Shutdown (sent by 10.9.0.1)"] and len(titles(r, "bfd")) == 2, titles(r, "bgp"))
        t = titles(two("tls"), "tls")
        check("lab TLS: each failure has its reason", len(t) == 6 and all(any(w in x for x in t) for w in ("unknown CA", "protocol version", "handshake failure", "cut off by the server", "not answered")), t)
    r = run([os.path.join(LL, "gre", "collector.pcap")])
    check("lab ERSPAN: one point per mirror session", len(r.points) == 2 and not any(x["kind"] in ("loss", "macmove") for x in r.findings), [p.label for p in r.points])
    r = lab("gA:a=ipip/gA-a.pcap", "gA:u=ipip/gA-u.pcap", "gB:a=ipip/gB-a.pcap")
    check("lab IPIP: tunnel between the two routers", top(r)[1] != top(r)[2] and len(top(r)) == 4, top(r))
print("\n%s" % ("all passed" if not fails else "failed %d: %s" % (len(fails), fails)))
sys.exit(bool(fails))
