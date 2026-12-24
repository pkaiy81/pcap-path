#!/usr/bin/env python3
# pcap-path.py - network path diagram and packet replay. Generated from pcappath/ (do not edit)

# ---------------------------------------------------------------- decode.py
# Read pcap / pcapng and decode frames down to the inner packet. Standard library only.
import gzip
import hashlib
import ipaddress
import struct

TUNNEL_PORTS = {6081: "GENEVE", 4789: "VXLAN", 8472: "VXLAN", 4790: "VXLAN-GPE"}
FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16


class CaptureError(Exception):
    pass


class Obs:
    """One sighting of a packet at one capture point."""
    __slots__ = ("pt", "no", "t", "len", "cut", "smac", "dmac", "vlan", "tun", "osrc", "odst", "vni",
                 "src", "dst", "proto", "sport", "dport", "ttl", "ipid", "df", "frag", "flags", "seq", "ack",
                 "win", "plen", "tsval", "itype", "icode", "pay", "arp", "info", "expert", "rep", "quoted", "mss", "span", "note", "same", "app")

    def __init__(self):
        for s in self.__slots__:
            setattr(self, s, None)
        self.rep = 1
        self.plen = 0
        self.frag = 0
        self.cut = False

    def tuple5(self):
        """Directional 5-tuple. ICMP echo uses its id in place of the ports."""
        return (self.proto, self.src, self.sport, self.dst, self.dport)

    def rtuple5(self):
        return (self.proto, self.dst, self.dport, self.src, self.sport)


def _open(path):
    with open(path, "rb") as f:
        head = f.read(2)
    return gzip.open(path, "rb") if head == b"\x1f\x8b" else open(path, "rb")


def read_capture(path, about=None):
    """Yield (frame number, time [ns], original length, data, linktype[, comments]).

    A truncated file is read as far as possible. Comments on the file and its interfaces are appended to the list about.
    """
    with _open(path) as f:
        magic = f.read(4)
        if len(magic) < 4:
            return
        if magic == b"\x0a\x0d\x0d\x0a":
            yield from _read_pcapng(f, [] if about is None else about)
            return
        kinds = {b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\xa1\xb2\xc3\xd4": (">", 1000),
                 b"\x4d\x3c\xb2\xa1": ("<", 1), b"\xa1\xb2\x3c\x4d": (">", 1)}
        if magic not in kinds:
            raise CaptureError("not a pcap / pcapng file: %s" % path)
        e, mul = kinds[magic]
        rest = f.read(20)
        if len(rest) < 20:
            return
        link = struct.unpack(e + "I", rest[16:20])[0] & 0x0FFFFFFF
        no = 0
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            sec, sub, cap, orig = struct.unpack(e + "IIII", h)
            data = f.read(cap)
            if len(data) < cap:
                return
            no += 1
            yield no, sec * 10**9 + sub * mul, orig, data, link


def _options(b, p, e):
    """Yield (code, value) of a pcapng option list that starts at p."""
    while p + 4 <= len(b):
        code, ln = struct.unpack(e + "HH", b[p:p + 4])
        if code == 0:
            return
        yield code, b[p + 4:p + 4 + ln]
        p += 4 + (ln + 3) // 4 * 4


def _text(v):
    return v.decode("utf-8", "replace").strip("\0 \r\n\t")


def _comments(b, p, e):
    """Comments of a packet, or None. A packet may carry several."""
    return [x for x in (_text(v) for code, v in _options(b, p, e) if code == 1) if x] or None if len(b) > p else None


def _read_pcapng(f, about):
    e, ifs, no = "<", [], 0
    first = True
    while True:
        if first:
            btype, first = 0x0A0D0D0A, False
            raw = f.read(4)
        else:
            h = f.read(8)
            if len(h) < 8:
                return
            raw = h[4:]
            btype = 0x0A0D0D0A if h[:4] == b"\x0a\x0d\x0d\x0a" else struct.unpack(e + "I", h[:4])[0]
        if btype == 0x0A0D0D0A:
            bom = f.read(4)
            e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            ifs = []
            blen = struct.unpack(e + "I", raw)[0]
            about.extend("File comment: " + x for x in _comments(f.read(max(0, blen - 12))[:-4], 12, e) or ())
            continue
        blen = struct.unpack(e + "I", raw)[0]
        if blen < 12:
            return
        body = f.read(blen - 8)
        if len(body) < blen - 8:
            return
        body = body[:-4]
        if btype == 1:                                   # Interface Description
            link = struct.unpack(e + "H", body[:2])[0]
            res, off = 10**6, 0
            for code, v in _options(body, 8, e):
                if code == 9 and v:
                    res = 2 ** (v[0] & 0x7F) if v[0] & 0x80 else 10 ** v[0]
                elif code == 14 and len(v) >= 8:
                    off = struct.unpack(e + "q", v[:8])[0]
                elif code in (1, 3) and _text(v):
                    about.append("Interface %d %s: %s" % (len(ifs), "comment" if code == 1 else "description", _text(v)))
            ifs.append((link, res, off))
        elif btype == 6:                                 # Enhanced Packet
            i, hi, lo, cap, orig = struct.unpack(e + "IIIII", body[:20])
            link, res, off = ifs[i] if i < len(ifs) else (1, 10**6, 0)
            no += 1
            yield no, ((hi << 32) | lo) * 10**9 // res + off * 10**9, orig, body[20:20 + cap], link, _comments(body, 20 + (cap + 3) // 4 * 4, e)
        elif btype == 2:                                 # obsolete Packet Block
            i, _, hi, lo, cap, orig = struct.unpack(e + "HHIIII", body[:20])
            link, res, off = ifs[i] if i < len(ifs) else (1, 10**6, 0)
            no += 1
            yield no, ((hi << 32) | lo) * 10**9 // res + off * 10**9, orig, body[20:20 + cap], link, _comments(body, 20 + (cap + 3) // 4 * 4, e)
        elif btype == 3:                                 # Simple Packet (has no timestamp)
            no += 1
            orig = struct.unpack(e + "I", body[:4])[0]
            yield no, 0, orig, body[4:4 + orig], ifs[0][0] if ifs else 1


def _mac(b):
    return "%02x:%02x:%02x:%02x:%02x:%02x" % tuple(b)


def _ip4(b):
    return "%d.%d.%d.%d" % tuple(b)


def decode(no, t, orig, data, link, note=None):
    o = Obs()
    o.no, o.t, o.len, o.note = no, t, orig, note
    o.cut = len(data) < orig
    try:
        _link(o, data, link)
    except (struct.error, IndexError, ValueError, TypeError):
        pass                                             # truncated frame: keep what was decoded
    return o


def _link(o, d, link):
    if link == 1:
        _ether(o, d)
    elif link == 113:                                    # Linux cooked v1
        if struct.unpack("!H", d[4:6])[0] == 6:
            o.smac = _mac(d[6:12])
        _l3(o, struct.unpack("!H", d[14:16])[0], d[16:])
    elif link == 276:                                    # Linux cooked v2
        if d[11] == 6:
            o.smac = _mac(d[12:18])
        _l3(o, struct.unpack("!H", d[0:2])[0], d[20:])
    elif link in (12, 14, 101, 228, 229):                # raw IP
        _l3(o, 0x86DD if d[0] >> 4 == 6 else 0x0800, d)
    elif link in (0, 108):                               # BSD loopback
        _l3(o, 0x86DD if d[4] >> 4 == 6 else 0x0800, d[4:])
    elif link == 105:                                    # 802.11
        _wlan(o, d)
    elif link == 127:                                    # 802.11 with radiotap
        _wlan(o, d[struct.unpack("<H", d[2:4])[0]:])


def _wlan(o, d):
    """802.11 data frames. Encrypted frames cannot be read and are left undecoded."""
    fc, fl = d[0], d[1]
    if (fc >> 2) & 3 != 2 or fl & 0x40:                 # not data, or protected
        return
    a1, a2, a3 = _mac(d[4:10]), _mac(d[10:16]), _mac(d[16:22])
    hl = 24
    to_ds, from_ds = fl & 1, fl & 2
    if to_ds and from_ds:
        o.dmac, o.smac, hl = a3, _mac(d[24:30]), 30
    else:
        o.dmac = a3 if to_ds else a1
        o.smac = a3 if from_ds else a2
    if fc & 0x80:                                        # QoS data
        hl += 2 + (4 if fl & 0x80 else 0)
    if fc & 0x40:                                        # null data, no payload
        return
    if d[hl:hl + 3] == b"\xaa\xaa\x03":
        _l3(o, struct.unpack("!H", d[hl + 6:hl + 8])[0], d[hl + 8:])


def _ether(o, d):
    o.dmac, o.smac = _mac(d[0:6]), _mac(d[6:12])
    et, p = struct.unpack("!H", d[12:14])[0], 14
    while et in (0x8100, 0x88A8, 0x9100):
        o.vlan = struct.unpack("!H", d[p:p + 2])[0] & 0xFFF
        et, p = struct.unpack("!H", d[p + 2:p + 4])[0], p + 4
    _l3(o, et, d[p:])


def _l3(o, et, d):
    if et == 0x0800:
        ihl = (d[0] & 15) * 4
        total, o.ipid, fr = struct.unpack("!HHH", d[2:8])
        o.ttl, proto = d[8], d[9]
        o.src, o.dst = _ip4(d[12:16]), _ip4(d[16:20])
        o.df, o.frag = bool(fr & 0x4000), (fr & 0x1FFF) * 8
        more = bool(fr & 0x2000)
        # TSO frames may carry total=0
        plen = (total or len(d)) - ihl
        _l4(o, proto, d[ihl:ihl + plen], plen, more)
    elif et == 0x86DD:
        plen, nh, o.ttl = struct.unpack("!HBB", d[4:8])
        o.src, o.dst = str(ipaddress.IPv6Address(d[8:24])), str(ipaddress.IPv6Address(d[24:40]))
        p = d[40:]
        more = False
        plen = plen or len(p)
        while nh in (0, 43, 44, 60):
            if nh == 44:
                fr, o.ipid = struct.unpack("!HI", p[2:8])
                o.frag, more, ln = fr & 0xFFF8, bool(fr & 1), 8
            else:
                ln = (p[1] + 1) * 8
            nh, p, plen = p[0], p[ln:], plen - ln
        _l4(o, nh, p[:plen], plen, more)
    elif et in (0x8847, 0x8848):                        # MPLS
        p, top = 0, None
        while True:
            v = struct.unpack("!I", d[p:p + 4])[0]
            if top is None:
                top = (v >> 12, v & 0xFF)
            p += 4
            if v & 0x100:                                # bottom of stack
                break
        if o.tun is None:
            o.tun, o.vni = "MPLS", top[0]
        nib = d[p] >> 4
        if nib in (4, 6):                                # L3VPN / plain IP: hops are counted in the label TTL
            _l3(o, 0x0800 if nib == 4 else 0x86DD, d[p:])
            if o.tun == "MPLS":
                o.ttl = top[1]
        else:                                            # pseudowire, with or without a control word
            _reset(o)
            _ether(o, d[p + 4 if nib == 0 else p:])
    elif et == 0x8864:                                   # PPPoE session
        ppp = struct.unpack("!H", d[6:8])[0]
        if ppp in (0x0021, 0x0057):
            _l3(o, 0x0800 if ppp == 0x0021 else 0x86DD, d[8:])
        else:
            o.proto = "PPP-0x%04x" % ppp
    elif et == 0x0806:
        op = struct.unpack("!H", d[6:8])[0]
        sha, spa, tha, tpa = _mac(d[8:14]), _ip4(d[14:18]), _mac(d[18:24]), _ip4(d[24:28])
        o.proto, o.src, o.dst, o.itype = "ARP", spa, tpa, op
        o.arp = (op, sha, spa, tha, tpa)
    else:
        o.proto = "0x%04x" % et
        o.pay = d[:32]


def _l4(o, proto, d, plen, more):
    if o.frag:                                           # later fragment: ports are unknown
        o.proto, o.plen, o.pay = "FRAG", plen, d[:32]
        return
    if proto == 6:
        o.proto = "TCP"
        if len(d) < 16:                                  # ICMP errors may quote only the first 8 bytes
            o.sport, o.dport, o.seq = struct.unpack("!HHI", d[:8])
            o.flags = o.ack = o.win = 0
            o.pay = b""
            return
        o.sport, o.dport, o.seq, o.ack, off, fl, o.win = struct.unpack("!HHIIBBH", d[:16])
        hl = (off >> 4) * 4
        o.flags, o.plen, o.pay = fl & 0x3F, max(0, plen - hl), d[hl:hl + 160]
        if o.plen and len(d) > hl:
            o.app = app_tcp(o, d[hl:])
        p, opts = 0, d[20:hl]
        while p < len(opts):
            k = opts[p]
            if k == 0:
                break
            if k == 1:
                p += 1
                continue
            ln = opts[p + 1]
            if ln < 2:
                break
            if k == 8:
                o.tsval = struct.unpack("!I", opts[p + 2:p + 6])[0]
            elif k == 2:
                o.mss = struct.unpack("!H", opts[p + 2:p + 4])[0]
            p += ln
    elif proto == 17:
        o.proto = "UDP"
        o.sport, o.dport, ulen = struct.unpack("!HHH", d[:6])
        o.plen, o.pay = max(0, plen - 8), d[8:40]
        if not more:
            o.app = app_udp(o, d[8:])
        kind = TUNNEL_PORTS.get(o.dport)
        if kind and o.tun is None and not more:
            _tunnel(o, kind, d[8:])
    elif proto in (1, 58):
        o.proto = "ICMP"
        ty, co = d[0], d[1]
        o.itype, o.icode, o.plen, o.pay = _icmp6(ty) if proto == 58 else ty, co, max(0, plen - 8), d[8:40]
        if o.itype in (0, 8):
            o.sport = o.dport = struct.unpack("!H", d[4:6])[0]
            o.seq = struct.unpack("!H", d[6:8])[0]
        elif o.itype in (3, 5, 11, 12) and proto == 1:   # quotes the head of the original packet
            if o.itype == 3 and co == 4:
                o.mss = struct.unpack("!H", d[6:8])[0]
            q = Obs()
            q.tun = "quoted"                             # stay on the outer headers of the quoted packet
            try:
                _l3(q, 0x0800, d[8:])
            except (struct.error, IndexError):
                pass
            if q.src:
                o.quoted = (q.proto, q.src, q.sport, q.dst, q.dport)
    elif proto in (4, 41) and o.tun is None and not more:   # IP in IP, IPv6 in IP
        o.tun, o.osrc, o.odst, o.vni = "IPIP" if proto == 4 else "6in4", o.src, o.dst, None
        _l3(o, 0x0800 if proto == 4 else 0x86DD, d)
    elif proto == 47 and len(d) >= 4 and o.tun is None and o.span is None:
        fl, et = struct.unpack("!HH", d[:4])
        p = 4 + (4 if fl & 0x8000 else 0)
        key = None
        if fl & 0x2000:
            key, p = struct.unpack("!I", d[p:p + 4])[0], p + 4
        if fl & 0x1000:
            p += 4
        if et in (0x88BE, 0x22EB):                       # ERSPAN II / III: a mirrored frame, not a path
            if et == 0x88BE:
                w = struct.unpack("!I", d[p:p + 4])[0]
                hl = 8
            else:
                w = struct.unpack("!I", d[p:p + 4])[0]
                hl = 12 + (8 if d[p + 11] & 1 else 0)
            o.span = (o.src, w & 0x3FF)
            vlan = (w >> 16) & 0xFFF
            _reset(o)
            _ether(o, d[p + hl:])
            if o.vlan is None and vlan:
                o.vlan = vlan
            return
        o.tun, o.osrc, o.odst, o.vni = "GRE", o.src, o.dst, key
        if et == 0x6558:
            _ether(o, d[p:])
        else:
            _l3(o, et, d[p:])
    else:
        o.proto = {2: "IGMP", 50: "ESP", 51: "AH", 89: "OSPF", 112: "VRRP", 132: "SCTP"}.get(proto, "IP-%d" % proto)
        o.plen, o.pay = plen, d[:32]


def _icmp6(ty):
    # Map ICMPv6 types to their v4 numbers. Others (neighbour discovery etc.) become 1000 + type
    return {128: 8, 129: 0, 1: 3, 3: 11}.get(ty, 1000 + ty)


def _tunnel(o, kind, d):
    if kind == "GENEVE":
        hl, pt, vni = 8 + (d[0] & 0x3F) * 4, struct.unpack("!H", d[2:4])[0], int.from_bytes(d[4:7], "big")
    else:
        hl, pt, vni = 8, 0x6558, int.from_bytes(d[4:7], "big")
    inner = d[hl:]
    if len(inner) < 14:                                  # e.g. GENEVE carrying only BFD
        return
    o.tun, o.osrc, o.odst, o.vni = kind, o.src, o.dst, vni
    _reset(o)
    if kind == "VXLAN-GPE":
        pt = {1: 0x0800, 2: 0x86DD, 3: 0x6558}.get(d[3], 0)
    if pt == 0x6558:
        _ether(o, inner)
    else:
        _l3(o, pt, inner)


def _reset(o):
    """Forget the outer headers before decoding an encapsulated frame."""
    o.src = o.dst = o.proto = o.sport = o.dport = o.pay = o.ttl = o.ipid = o.vlan = o.df = o.app = None
    o.plen = o.frag = 0


def digest(b):
    return hashlib.blake2b(b, digest_size=6).digest() if b else b""

# --------------------------------------------------------------- analyze.py
# Match the same packet across capture points, then work out paths, NAT and problems.
import bisect
import collections
import re
import statistics

MS = 10**6
SEC = 10**9
SPLIT_GAP = 150 * MS            # same content further apart than this is another packet (a retransmission)
VDR_MAC = "02:50:56:56:44:"     # NSX distributed router. Every host uses the same MAC, so treat it as one device per host
BCAST = "ff:ff:ff:ff:ff:ff"
HOST_RE = re.compile(r"(?i)(?:^|[-_.])((?:esxi?|host|hv|kvm|node|edge|vna|mgr|fw|lb|sw|rt|router|client|server|leaf|spine|tor|vtep|pe|gw)[-_]?\d+|edge)(?=[-_.]|$)")


def cnt(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


WAY = ("forward", "return")


class Point:
    def __init__(self, i, label, host, path):
        self.i, self.label, self.host, self.path = i, label, host, path
        self.file = path.replace("\\", "/").rsplit("/", 1)[-1]    # name shown to the reader
        self.obs = []
        self.t0 = self.t1 = 0       # capture range after clock correction
        self.off = 0                # how far this point's clock runs ahead [ns]
        self.clock = "reference"
        self.cut = 0
        self.about = []             # comments on the file and its interfaces
        self.lone = []              # (frame number, comment) of packets that could not be decoded


class Journey:
    """The trail of one packet. obs is in the order it passed."""
    __slots__ = ("obs", "conv", "dir", "path", "stages", "flags", "lost", "parent", "t", "i")

    def __init__(self, obs):
        self.obs, self.conv, self.dir, self.path, self.stages = obs, None, 0, None, None
        self.flags, self.lost, self.parent, self.t, self.i = set(), None, None, obs[0].t, -1


class Union:
    def __init__(self):
        self.p = {}

    def find(self, x):
        p = self.p
        p.setdefault(x, x)
        while p[x] != x:
            p[x] = p[p[x]]
            x = p[x]
        return x

    def join(self, a, b):
        a, b = self.find(a), self.find(b)
        if a != b:
            self.p[b] = a


def guess_labels(paths):
    """Derive (point name, host name) from file names."""
    stems = [re.sub(r"(?i)\.(pcapng|pcap|cap)(\.gz)?$", "", p.replace("\\", "/").rsplit("/", 1)[-1]) for p in paths]
    out = []
    for s in stems:
        m = HOST_RE.search(s)
        out.append((s, m.group(1).lower() if m else ""))
    return out


# ---------------------------------------------------------- packet identity
def _vdr(mac):
    return mac is not None and mac.startswith(VDR_MAC)


def ident(o, n):
    """Key built only from fields that NAT and routing leave alone."""
    p = o.proto
    if p is None:
        return None
    d = digest(o.pay[:n]) if o.pay and n else b""
    if o.dst and (o.dst.startswith("ff") or ":" not in o.dst and o.dst[:3].isdigit() and 224 <= int(o.dst.split(".")[0]) < 240):
        d += (o.src or "").encode()                      # multicast is never translated; do not merge senders
    if p == "TCP":
        return ("T", o.seq, o.ack if o.flags & ACK else 0, o.flags & ~PSH, o.plen > 0, o.tsval, d)
    if p == "ICMP":
        if o.itype in (0, 8):
            return ("I", o.itype, o.seq, o.plen, d)
        if o.quoted is None:                             # ICMPv6 neighbour discovery etc.: the body tells them apart
            return ("E", o.itype, o.icode, o.plen, d, o.ipid)
        return ("E", o.itype, o.icode, o.plen, o.quoted[4], o.ipid)
    if p == "ARP":
        return ("A",) + o.arp
    if p == "UDP":
        return ("U", o.plen, d, o.ipid)
    return (p, o.plen, d, o.ipid, o.frag)


def payload_len(points):
    """If a file was cut by snaplen, use a length that every point can provide."""
    n = 32
    for p in points:
        for o in p.obs:
            if o.cut and o.plen and o.pay is not None and len(o.pay) < min(n, o.plen):
                n = len(o.pay)
    return n


# ----------------------------------------------------------------- clocks
def align_clocks(points, keys, notes):
    """Estimate each point's clock skew from the time differences in both directions.

    forward difference = skew + delay, return difference = skew - delay, so the mean is the skew.
    """
    seen = []
    for p in points:
        first, bad = {}, set()
        for o in p.obs:
            k = keys[id(o)]
            if k is None or k[0] == "A":
                continue
            if k in first:
                if o.t - first[k].t > SPLIT_GAP:
                    bad.add(k)
            else:
                first[k] = o
        seen.append({k: o for k, o in first.items() if k not in bad})
    edges = []
    for a in range(len(points)):
        for b in range(a + 1, len(points)):
            common = seen[a].keys() & seen[b].keys()
            if not common:
                continue
            cls = collections.defaultdict(list)
            for k in common:
                oa, ob = seen[a][k], seen[b][k]
                cls[(oa.src, oa.dst)].append(ob.t - oa.t)
            both, n2 = [], 0
            for (s, d), v in cls.items():
                if s < d and (d, s) in cls:
                    w = cls[(d, s)]
                    m1, m2 = statistics.median(v), statistics.median(w)
                    both.append((min(len(v), len(w)), (m1 + m2) / 2, abs(m1 - m2) / 2))
            same = points[a].host and points[a].host == points[b].host
            if both:
                n2 = sum(x[0] for x in both)
                _, th, half = max(both)
                zero = abs(th) <= half + 0.1 * MS or (same and abs(th) < 5 * MS)
                edges.append((2, n2, a, b, 0 if zero else th, half))
            else:
                m = statistics.median([x for v in cls.values() for x in v])
                far = abs(m) > 50 * MS and not same
                edges.append((1, len(common), a, b, m if far else 0, None))
        for b in range(a + 1, len(points)):
            if points[a].host and points[a].host == points[b].host:
                edges.append((0, 0, a, b, 0, 0))         # same host, same clock
    edges.sort(key=lambda x: (x[0] == 0, x[0], x[1]), reverse=True)
    adj, uf = collections.defaultdict(list), Union()
    for q, n, a, b, th, half in edges:
        if uf.find(a) != uf.find(b):
            uf.join(a, b)
            adj[a].append((b, th, q, half))
            adj[b].append((a, -th, q, half))
    done = set()
    for r in sorted(range(len(points)), key=lambda i: -len(points[i].obs)):
        if r in done:
            continue
        points[r].clock = "reference"
        stack = [r]
        done.add(r)
        while stack:
            x = stack.pop()
            for y, th, q, half in adj[x]:
                if y in done:
                    continue
                done.add(y)
                stack.append(y)
                points[y].off = points[x].off + int(th)
                points[y].clock = {2: "estimated from both directions", 1: "rough, one direction only", 0: "same host"}[q]
    for p in points:
        for o in p.obs:
            o.t -= p.off
        if abs(p.off) >= 0.1 * MS:
            notes.append("The clock of %s is %s%.3f ms off the reference. Corrected (%s)." % (
                p.label, "+" if p.off > 0 else "-", abs(p.off) / MS, p.clock))


# --------------------------------------------------------- packet journeys
def build_journeys(points, keys):
    buckets = collections.defaultdict(list)
    for p in points:
        for o in p.obs:
            k = keys[id(o)]
            if k is not None:
                buckets[k].append(o)
    out = []
    for k, obs in buckets.items():
        obs.sort(key=lambda o: (o.t, o.no))
        run = [obs[0]]
        for o in obs[1:]:
            if o.t - run[-1].t > SPLIT_GAP:
                _finish(run, k, out)
                run = [o]
            else:
                run.append(o)
        _finish(run, k, out)
    out.sort(key=lambda j: (j.t, j.obs[0].no))
    return out


def _finish(run, k, out):
    if k[0] == "T" and len(run) > 1:                     # split duplicate ACKs without timestamps by IP ID
        by = collections.defaultdict(list)
        for o in run:
            by[o.ipid].append(o)
        if len(by) > 1 and None not in by and 0 not in by:
            sets = {frozenset(o.pt.i for o in v) for v in by.values()}
            if len(sets) == 1:
                for v in by.values():
                    out.append(Journey(_order(v)))
                return
    elif k[0] == "I" and len(run) > 1:                   # different hosts sending identical pings
        uf = Union()
        for o in run:
            uf.join(("ip", o.src), ("ip", o.dst))
        by = collections.defaultdict(list)
        for o in run:
            by[uf.find(("ip", o.src))].append(o)
        for v in by.values():
            out.append(Journey(_order(v)))
        return
    out.append(Journey(_order(run)))


def _cost(a, b):
    """How implausible it is for b to come right after a."""
    c = 3 if a.ttl is not None and b.ttl is not None and b.ttl > a.ttl else 0
    if not a.dmac or not b.dmac or a.dmac == b.smac or (_vdr(a.dmac) and _vdr(b.smac)):
        return c
    if a.dmac == b.dmac:
        return c + (a.dst != b.dst)
    if a.smac == b.smac:
        return c + (0 if _vdr(b.dmac) else 2 if _vdr(a.dmac) else 1)
    return c + 1


def _state(o):
    return (o.smac, o.dmac, o.ttl, o.src, o.dst, o.sport, o.dport)


def _tol(a, b):
    return 0.2 * MS if a.pt.host == b.pt.host and a.pt.off == b.pt.off else 3 * MS


def _order(obs):
    """Sort sightings into the order the packet passed.

    Sightings with the same headers are on the same leg and are grouped; legs are placed in time order.
    Neighbours are swapped, within the timing error, only where TTL and MAC continuity is broken.
    Repeats of the same headers at the same point are folded into one and counted (rep).
    """
    states = {}
    for o in obs:
        v = states.setdefault(_state(o), [])
        q = next((x for x in v if x.pt is o.pt and x.vni == o.vni and x.vlan == o.vlan), None)
        if q is None:
            v.append(o)
        else:
            q.rep += 1
            o.same = q
            if o.note:
                q.note = (q.note or []) + [x for x in o.note if x not in (q.note or ())]
    st = list(states.values())
    if 1 < len(st) <= 24:
        def total(x):
            c, taken = 0, set()                          # taken: the form after a distributed router took it
            for k, v in enumerate(x):
                o = v[0]
                if k:
                    c += _cost(x[k - 1][0], o)
                if _vdr(o.dmac):
                    taken.add((o.smac, o.ttl))
                elif (o.smac, o.ttl) in taken:           # the earlier form cannot come later
                    c += 1
            return c

        now = total(st)
        for _ in range(len(st)):
            best = None
            if now:
                for i in range(1, len(st)):
                    for k in range(i - 1, -1, -1):       # try moving item i in front of item k
                        if st[i][0].t - st[k][0].t > _tol(st[i][0], st[k][0]):
                            break
                        x = st[:k] + [st[i]] + st[k:i] + st[i + 1:]
                        v = total(x)
                        if v < now and (best is None or v < best[0]):
                            best = (v, x)
            if best is None:
                break
            now, st = best
    return [o for v in st for o in v]


def settle_order(journeys):
    """Points watching the same wire swap places with timing jitter; settle their order by majority."""
    votes = collections.Counter()

    def runs(j):
        i = 0
        while i < len(j.obs):
            k = i + 1
            while k < len(j.obs) and _state(j.obs[k]) == _state(j.obs[i]):
                k += 1
            if k - i > 1:
                yield i, k
            i = k

    for j in journeys:
        for i, k in runs(j):
            for x in range(i, k):
                for y in range(x + 1, k):
                    a, b = j.obs[x], j.obs[y]
                    votes[(a.smac, a.dmac, a.pt.i, b.pt.i)] += 1
    for j in journeys:
        prev = None                                      # host that last saw the previous leg
        for i, k in runs(j):
            if i:
                prev = j.obs[i - 1].pt.host
            for _ in range(k - i):
                for x in range(i, k - 1):
                    a, b = j.obs[x], j.obs[x + 1]
                    if abs(b.t - a.t) > _tol(a, b):
                        continue
                    ab, ba = votes[(a.smac, a.dmac, a.pt.i, b.pt.i)], votes[(a.smac, a.dmac, b.pt.i, a.pt.i)]
                    if ba > ab or (ba == ab and b.pt.i < a.pt.i):
                        j.obs[x], j.obs[x + 1] = b, a
            run = j.obs[i:k]
            if any(o.tun for o in run) and not all(o.tun for o in run):
                # sending host: before encapsulation -> after; receiving host: encapsulated -> decapsulated
                hosts = []
                for o in sorted(run, key=lambda o: o.t):
                    if o.pt.host not in hosts:
                        hosts.append(o.pt.host)
                if prev in hosts:
                    hosts.remove(prev)
                    hosts.insert(0, prev)
                send = hosts[0] if prev == hosts[0] or len(hosts) > 1 else None
                run.sort(key=lambda o: (hosts.index(o.pt.host), (o.tun is None) == (o.pt.host != send)))
                j.obs[i:k] = run
        j.t = min(o.t for o in j.obs)


# ---------------------------------------------------------------- devices
class Devices:
    """Build devices from MAC addresses. MACs given the same name are merged."""

    def __init__(self, names):
        self.names = names
        self.ipmac = collections.defaultdict(dict)       # ip -> {mac: first seen}
        self.alias = Union()
        self.ids, self.list = {}, []
        self.tep = {}                                    # tunnel source IP -> host
        self.anycast = set()                             # MACs shared by several routers (EVPN anycast gateway)
        self.ptctx = {}                                  # capture point -> tunnel endpoint it sits behind
        self.seen = collections.defaultdict(set)         # (ip, mac) -> capture points where the pair was seen

    def learn(self, points, journeys):
        for p in points:
            for o in p.obs:
                if o.arp and o.arp[2] != "0.0.0.0" and not _vdr(o.arp[1]):
                    self._own(o.arp[2], o.arp[1], o.t, o.pt)
        for j in journeys:
            o = j.obs[0]
            if o.tun != "MPLS" and o.smac and o.src and o.ttl in (64, 128, 255) and not _vdr(o.smac) and int(o.smac[:2], 16) & 1 == 0 \
                    and o.smac != "00:00:00:00:00:00":
                self._own(o.src, o.smac, o.t, o.pt)

        for j in journeys:                               # a translated address belongs to the device that translated it
            for a, b in zip(j.obs, j.obs[1:]):
                if a.proto == "ARP" or not (a.dmac and b.smac) or a.dmac == b.dmac:
                    continue
                if a.src != b.src and b.src not in self.ipmac and not _vdr(b.smac):
                    self._own(b.src, b.smac, b.t)
                if a.dst != b.dst and a.dst not in self.ipmac and not _vdr(a.dmac):
                    self._own(a.dst, a.dmac, a.t)
        # failover: if only the source MAC changes (same point, direction and TTL), both MACs own the address
        peers = collections.defaultdict(dict)
        for p in points:
            for o in p.obs:
                if o.src and o.ttl and o.smac and not _vdr(o.smac):
                    peers[(p.i, o.src, o.ttl, o.dmac, o.vlan, o.vni)].setdefault(o.smac, o.t)
        for (_, ip, *_), macs in peers.items():
            if len(macs) > 1 and any(m in self.ipmac.get(ip, ()) for m in macs):
                for m, t in macs.items():
                    self._own(ip, m, t)
        votes = collections.defaultdict(collections.Counter)
        for j in journeys:
            for a, b in zip(j.obs, j.obs[1:]):
                if b.tun and not a.tun and _vdr(b.smac) and _state(a) == _state(b) and a.pt.host == b.pt.host:
                    votes[b.osrc][b.pt.host] += 1
        self.tep = {ip: c.most_common(1)[0][0] for ip, c in votes.items()}

    def ctx(self, o, side):
        """Which router a shared MAC belongs to here: the tunnel endpoint, else the capture point's host."""
        if o.tun and o.osrc:
            ip = o.osrc if side == "s" else o.odst
            return self.tep.get(ip, ip)
        return self.ptctx.get(o.pt.i) or o.pt.host or o.pt.label

    def ident(self, o, side):
        """MAC of one side of o, made distinct per router when the MAC is shared."""
        m = o.smac if side == "s" else o.dmac
        return "%s@%s" % (m, self.ctx(o, side)) if m in self.anycast else m

    def _own(self, ip, mac, t, pt=None):
        if pt is not None:
            self.seen[(ip, mac)].add(pt)
        m = self.ipmac[ip]
        if mac not in m or t < m[mac]:
            m[mac] = t

    def owns(self, mac, ip):
        return mac in self.ipmac.get(ip, ())

    def key(self, mac, host, ctx=None):
        if mac.startswith(VDR_MAC):
            return "%s@%s" % (mac[:-3], host)            # :52, :53 etc. are the same distributed router
        if mac in self.anycast:
            return self.alias.find("%s@%s" % (mac, ctx or ""))
        return self.alias.find(mac)

    def by_mac(self, mac, host, ctx=None):
        if mac is None or mac == "00:00:00:00:00:00":
            return None
        if mac == BCAST or int(mac[:2], 16) & 1:
            return self._get(("bcast",), "bcast/mcast", "bcast")
        k = self.key(mac, host, ctx)
        kind = "dr" if mac.startswith(VDR_MAC) else "mac"
        d = self._get(("mac", k), None, kind)
        self.list[d]["macs"].add(mac)
        if mac in self.anycast and ctx:
            self.list[d].setdefault("at", set()).add(ctx)
        return d

    def by_ip(self, ip):
        """A peer beyond the capture points: the device if its MAC is known and unique, else an IP-only device."""
        macs = list(self.ipmac.get(ip, ()))
        if len({self.alias.find(m) for m in macs}) == 1:
            return self.by_mac(macs[0], "")
        return self._get(("ip", ip), None, "far", ip)

    def hidden(self, a, b):
        return self._get(("hidden", a.pt.i, b.pt.i), "unseen router", "hidden")

    def _get(self, k, name, kind, ip=None):
        if kind == "mac":
            nm = self._name_of_mac(k[1])
        elif kind == "far":
            nm = self.names.get(ip)
        else:
            nm = None
        if nm:
            k = ("name", nm)
        if k not in self.ids:
            self.ids[k] = len(self.list)
            self.list.append({"name": nm or name, "kind": kind, "macs": set(), "ips": set(), "key": k, "host": ""})
            if kind == "dr":
                self.list[-1]["host"] = k[1].split("@", 1)[1] if k[0] == "mac" else ""
        d = self.ids[k]
        if ip:
            self.list[d]["ips"].add(ip)
        return d

    def _name_of_mac(self, root):
        for m in [root] + [x for x in self.alias.p if x != root and self.alias.find(x) == root]:
            if m in self.names:
                return self.names[m]
        for m in [root] + [x for x in self.alias.p if x != root and self.alias.find(x) == root]:
            if "@" in m and m.split("@", 1)[1] in self.names:   # anycast gateway named after its router
                return self.names[m.split("@", 1)[1]]
        members = {root} | {x for x in self.alias.p if self.alias.find(x) == root}
        for ip, nm in self.names.items():
            if members & {"%s@%s" % (m, c) if m in self.anycast else m for m in self.ipmac.get(ip, ())
                          for c in ([""] if m not in self.anycast else {x.split("@", 1)[1] for x in members if "@" in x})}:
                return nm
        return None

    def finish(self, journeys):
        ends = collections.Counter()
        for j in journeys:
            nodes = [x for x in j.path if isinstance(x, int) and x >= 0]
            for n in nodes[1:-1]:
                ends[n] += 1
        own = collections.defaultdict(list)
        for ip, macs in self.ipmac.items():
            for m in macs:
                if not m.startswith(VDR_MAC):
                    own[self.alias.find(m)].append(ip)
        for i, d in enumerate(self.list):
            for m in d["macs"]:
                if d["kind"] != "dr":
                    d["ips"].update(own.get(self.alias.find(m), ()))
            if d.get("at"):                              # anycast gateway: keep the addresses seen on this router's side
                mine = {ip for ip in d["ips"] for m in d["macs"] if m in self.anycast
                        and any((self.ptctx.get(p.i) or p.host or p.label) in d["at"] for p in self.seen.get((ip, m), ()))}
                d["ips"] = mine | {ip for ip in d["ips"] if not any(m in self.anycast for m in self.ipmac.get(ip, ()))}
            d["relay"] = ends[i]
            if d["name"]:
                continue
            ips = sorted(d["ips"], key=lambda s: (":" in s, s))
            tail = min(d["macs"])[-8:] if d["macs"] else ""
            if d.get("at"):
                d["name"] = "anycast GW @ " + "/".join(sorted(self.names.get(c, c) for c in d["at"]))
            elif d["kind"] == "dr":
                d["name"] = "NSX DR" + (" (%s)" % d["host"] if d["host"] else "")
            elif d["kind"] == "far":
                d["name"] = ips[0]
            elif ips and not ends[i]:
                d["name"] = ips[0]
            elif ends[i]:
                d["name"] = "hop " + (ips[0] + (" +%d" % (len(ips) - 1) if len(ips) > 1 else "") if ips else tail)
            else:
                d["name"] = "device " + tail
        same = collections.Counter(d["name"] for d in self.list)
        for d in self.list:
            if same[d["name"]] > 1 and d["macs"] and d["kind"] == "mac":
                d["name"] += " [%s]" % min(d["macs"])[-8:]


def _same_leg(a, b):
    """Are a and b sightings on the same leg, with no hop in between?"""
    if a.dmac is None or b.dmac is None:
        return a.ttl == b.ttl
    if a.dmac == b.dmac and a.ttl == b.ttl and a.dst == b.dst:
        return True
    # an NSX distributed router may rewrite the destination MAC of a received frame or decrement TTL twice
    return a.smac == b.smac and _vdr(b.dmac) and (
        _vdr(a.dmac) or (a.ttl, a.src, a.dst, a.sport) == (b.ttl, b.src, b.dst, b.sport))


def learn_anycast(journeys, dev):
    """Find gateway MACs shared by several routers (EVPN anycast gateway with symmetric IRB).

    The same MAC takes the packet in on one side and sends it out on the other, the TTL drops by two or
    more on the way, and the two ends sit behind different tunnel endpoints or hosts.
    """
    votes = collections.defaultdict(collections.Counter)
    for j in journeys:
        tk = [k for k, o in enumerate(j.obs) if o.tun and o.osrc]
        if not tk:
            continue
        a, z = j.obs[tk[0]], j.obs[tk[-1]]
        for k, o in enumerate(j.obs):
            if not o.tun and k < tk[0]:
                votes[o.pt.i][dev.tep.get(a.osrc, a.osrc)] += 1
            elif not o.tun and k > tk[-1]:
                votes[o.pt.i][dev.tep.get(z.odst, z.odst)] += 1
    dev.ptctx = {p: c.most_common(1)[0][0] for p, c in votes.items()}
    for j in journeys:
        obs = j.obs
        for x, a in enumerate(obs):
            m = a.dmac
            if not m or a.ttl is None or _vdr(m) or int(m[:2], 16) & 1 or m in dev.anycast or a.proto == "ARP":
                continue
            for y in range(x + 1, len(obs)):
                b = obs[y]
                if b.smac == m:
                    if b.ttl is not None and a.ttl - b.ttl >= 2 and dev.ctx(a, "d") != dev.ctx(b, "s") \
                            and not any(o.smac == m for o in obs[x + 1:y]):
                        dev.anycast.add(m)
                    break


def learn_aliases(journeys, dev):
    """TTL down by one and both MACs changed: two interfaces of the same router."""
    votes = collections.Counter()
    for j in journeys:
        for a, b in zip(j.obs, j.obs[1:]):
            if a.ttl is None or b.ttl is None or a.ttl - b.ttl != 1 or not (a.dmac and b.smac):
                continue
            m, n = a.dmac, b.smac
            if m == n or m == b.dmac or n == a.smac or m.startswith(VDR_MAC) or n.startswith(VDR_MAC):
                continue
            nk = dev.ident(b, "s")
            if any(nk in (dev.ident(o, "s"), dev.ident(o, "d")) for o in j.obs if o is not b and o.dmac != b.dmac):
                continue
            m, n = dev.ident(a, "d"), nk
            votes[(m, n)] += 1
    for (m, n), _ in votes.items():
        dev.alias.join(m, n)


def _dr_host(legs, i):
    """Which host's distributed router sits between legs i and i+1: the host seen most on either side."""
    c = collections.Counter()
    for o in legs[i] + (legs[i + 1] if i + 1 < len(legs) else []):
        if not o.tun and (_vdr(o.smac) or _vdr(o.dmac)):
            c[o.pt.host] += 1
    near = legs[i][-1].pt.host
    return max(c, key=lambda h: (c[h], h == near)) if c else near


def build_path(j, dev):
    """Build [device, sighting, sighting, device, ...]. Sightings are -(index+1); None marks a stretch not directly seen."""
    legs = [[j.obs[0]]]
    for o in j.obs[1:]:
        if _same_leg(legs[-1][-1], o):
            legs[-1].append(o)
        else:
            legs.append([o])
    path, keep = [], []
    hosts = [_dr_host(legs, i) for i in range(len(legs))]
    a = legs[0][0]
    first = dev.by_mac(a.smac, dev.tep.get(a.osrc, "") if a.tun else a.pt.host, dev.ctx(a, "s"))
    if first is None:
        path.append(dev.by_ip(a.src) if a.src else dev.hidden(a, a))
    else:
        if a.src and a.proto != "ARP" and not dev.owns(a.smac, a.src) and dev.list[first]["kind"] != "bcast":
            far = dev.by_ip(a.src)
            if far != first:
                path += [far, None]
        path.append(first)
    for i, leg in enumerate(legs):
        # in nested labs a copy of the frame also reaches other hosts' distributed routers; drop the side copies
        into = {hosts[i]}                                # host of the receiving distributed router
        outof = {hosts[i - 1] if i else leg[0].pt.host,  # host of the sending one, and the host that received it next
                 legs[i + 1][0].pt.host if i + 1 < len(legs) else leg[-1].pt.host} | {o.pt.host for o in leg if o.tun}
        main = [o for o in leg if o.tun or not (_vdr(o.dmac) and o.pt.host not in into
                                                or _vdr(o.smac) and o.pt.host not in outof)] or leg
        if len(main) < len(leg):
            j.flags.add("dup")
        for o in main:
            keep.append(o)
            path.append(-len(keep))
        if i + 1 == len(legs):
            break
        a, b = leg[-1], legs[i + 1][0]
        m = None
        if a.dmac is None or b.smac is None:
            n = dev.hidden(a, b)
        elif a.dmac == b.dmac:                           # same destination MAC: the device with the source MAC forwarded it
            n = dev.by_mac(b.smac, hosts[i], dev.ctx(b, "s")) if b.smac != a.smac else dev.hidden(a, b)
        else:
            n, m = dev.by_mac(a.dmac, hosts[i], dev.ctx(a, "d")), dev.by_mac(b.smac, hosts[i], dev.ctx(b, "s"))
        path.append(n)
        if m is not None and m != n and m not in path and dev.list[m]["kind"] != "bcast":
            path += [None, m]                            # the stretch in between was not captured
    z = legs[-1][-1]
    last = dev.by_mac(z.dmac, z.pt.host, dev.ctx(z, "d"))
    if last is None:
        path.append(dev.by_ip(z.dst) if z.dst else dev.hidden(z, z))
    else:
        path.append(last)
        if z.dst and z.proto != "ARP" and not dev.owns(z.dmac, z.dst) and dev.list[last]["kind"] != "bcast":
            far = dev.by_ip(z.dst)
            if far != last:
                path += [None, far]
    j.obs, j.path = keep, path
    # stage = (point, previous device, next device), so two passes of one point stay distinct
    stages, prev = [], None
    for k, x in enumerate(path):
        if x is None:
            continue
        if x >= 0:
            prev = x
        else:
            nxt = next((y for y in path[k + 1:] if y is not None and y >= 0), None)
            stages.append((keep[-x - 1].pt.i, prev, nxt))
    j.stages = stages


# ---------------------------------------------------------- conversations
class Conv:
    def __init__(self, i):
        self.i, self.js, self.proto, self.client, self.server = i, [], "", None, None
        self.group = None
        self.back_of = None                              # for the back side of a load balancer: the front conversation


def _tuple(o):
    if o.proto == "ARP":
        a, b = sorted((o.src, o.dst))
        return ("ARP", a, None, b, None), ("ARP", b, None, a, None)
    if o.sport is None:
        return (o.proto, o.src or o.smac, None, o.dst or o.dmac, None), (o.proto, o.dst or o.dmac, None, o.src or o.smac, None)
    return o.tuple5(), o.rtuple5()


def build_convs(journeys):
    uf = Union()
    for j in journeys:
        t0, r0 = _tuple(j.obs[0])
        for o in j.obs[1:]:
            t, r = _tuple(o)
            uf.join(t0, t)
            uf.join(r0, r)
    known = set(uf.p)
    convs, index = [], {}
    later = []
    for j in journeys:
        o = j.obs[0]
        if o.quoted:
            later.append(j)
            continue
        t, r = _tuple(o)
        a, b = uf.find(t), uf.find(r)
        k = index.get(a)
        if k is None:
            c = Conv(len(convs))
            convs.append(c)
            index[a] = (c, 0)
            if b != a:
                index[b] = (c, 1)
            k = index[a]
        j.conv, j.dir = k
        if o.proto == "ARP":
            j.dir = 0 if o.itype == 1 else 1
        j.conv.js.append(j)
    for j in later:                                      # file ICMP errors under the traffic that caused them
        q = j.obs[-1].quoted if j.obs[-1].quoted in known else j.obs[0].quoted
        k = index.get(uf.find(q)) if q in uf.p else None
        if k is None:
            c = Conv(len(convs))
            convs.append(c)
            index[uf.find(q)] = k = (c, 0)
            index[uf.find((q[0], q[3], q[4], q[1], q[2]))] = (c, 1)
        j.conv, j.dir = k[0], 1 - k[1]
        j.conv.js.append(j)
    for c in convs:
        c.js.sort(key=lambda j: j.t)
        _orient(c)
    return convs


def _orient(c):
    """Make dir 0 mean initiator -> responder."""
    flip = None
    for j in c.js:
        o = j.obs[0]
        if o.proto == "TCP" and o.flags & SYN:
            flip = (j.dir == 1) != bool(o.flags & ACK)
            break
        if o.proto == "ICMP" and o.itype in (0, 8):
            flip = (j.dir == 1) != (o.itype == 0)
            break
    if flip is None:
        j = next((j for j in c.js if not j.obs[0].quoted), None)
        o = j.obs[0] if j else None
        if o is not None and o.sport is not None and o.proto in ("TCP", "UDP"):
            low = o.sport < o.dport and o.sport < 10000
            flip = (j.dir == 1) != low
    if flip and c.js[0].obs[0].proto != "ARP":
        for j in c.js:
            j.dir = 1 - j.dir
    j = next((j for j in c.js if j.dir == 0 and not j.obs[0].quoted), None)
    r = next((j for j in c.js if j.dir == 1 and not j.obs[0].quoted), None)
    if j:
        o = j.obs[0]
        c.client, c.server = (o.src or o.smac, o.sport), (o.dst or o.dmac, o.dport)
    elif r:
        o = r.obs[-1]
        c.client, c.server = (o.dst or o.dmac, o.dport), (o.src or o.smac, o.sport)
    else:
        q = c.js[0].obs[0].quoted
        c.client, c.server = (q[1], q[2]), (q[3], q[4])
    c.proto = (j or r).obs[0].proto if (j or r) else c.js[0].obs[0].quoted[0]
    if r and c.proto == "TCP" and not j:
        pass


def _request_sig(o):
    """What front and back share. Load balancers change the HTTP version and add headers, so use only the request line and Host."""
    m = re.match(rb"([A-Z]{3,8} \S+) HTTP/1\.\d\r\n", o.pay)
    if m:
        h = re.search(rb"(?i)\r\nhost: *([^\r\n]+)", o.pay)
        return m.group(1), h.group(1) if h else b""
    return (o.pay[:32],)


def link_proxies(convs, dev):
    """Pair the front and back connections of a device that re-originates them, such as a load balancer.

    Conditions: the device the front connects to opened the back, the first request matches, and the back
    started shortly after the front.
    """
    def first_data(c):
        for j in c.js:
            if j.dir == 0 and j.obs[0].proto == "TCP" and j.obs[0].plen >= 16:
                return j
        return None

    back = collections.defaultdict(list)
    tcp = [c for c in convs if c.proto == "TCP"]
    starts = {}
    for c in tcp:
        syn = next((j for j in c.js if j.dir == 0 and j.obs[0].proto == "TCP" and j.obs[0].flags & SYN), None)
        d = first_data(c)
        if syn and d:
            starts[c.i] = (syn, d)
            back[(syn.obs[0].smac, _request_sig(d.obs[0]))].append(c)
    used = set()
    for c in tcp:
        if c.i not in starts:
            continue
        syn, d = starts[c.i]
        z = syn.obs[-1]
        best = None
        for b in back.get((z.dmac, _request_sig(d.obs[0])), ()):
            if b is c or b.i in used or b.client[0] == c.client[0] and b.server == c.server:
                continue
            bs, bd = starts[b.i]
            if 0 <= bs.t - syn.t < 5 * SEC and bd.t >= d.t - 3 * MS and (best is None or bd.t < starts[best.i][1].t):
                best = b
        if best is not None and not str(z.dmac).startswith(VDR_MAC):
            used.add(best.i)
            best.back_of = c
    for c in convs:                                      # with several stages, go back to the outermost front
        seen = set()
        while c.back_of is not None and c.back_of.back_of is not None and c.i not in seen:
            seen.add(c.i)
            c.back_of = c.back_of.back_of


class Group:
    """Traffic between the same peers and service; one row under Conversations in the page."""

    def __init__(self, i, key):
        self.i, self.key, self.convs, self.js, self.findings, self.graph, self.segs = i, key, [], [], [], None, []

    @property
    def title(self):
        p, c, s, port = self.key
        if p == "ARP":
            return "%s ⇔ %s" % (c, s)
        return "%s → %s%s" % (c, s, ":%d" % port if port is not None and p != "ICMP" else "")


def build_groups(convs):
    idx, groups = {}, []
    for c in convs:
        f = c.back_of or c
        port = f.server[1] if f.proto in ("TCP", "UDP") else None
        k = (f.proto, f.client[0], f.server[0], port)
        if k not in idx:
            idx[k] = Group(len(groups), k)
            groups.append(idx[k])
        g = idx[k]
        g.convs.append(c)
        c.group = g
        g.js.extend(c.js)
    for g in groups:
        g.js.sort(key=lambda j: j.t)
    return groups


# ------------------------------------------------------------------ graph
def build_graph(g):
    """Device placement for the path diagram, left to right in forward order."""
    var = collections.Counter()
    links = {}
    for j in g.js:
        nodes = [x for x in j.path if x is not None and x >= 0]
        back = j.conv.back_of is not None
        seq = nodes if j.dir == 0 else nodes[::-1]
        seen, uniq = set(), []
        for n in seq:
            if n not in seen:
                seen.add(n)
                uniq.append(n)
        var[(j.dir, back, tuple(uniq))] += 1
        a, gap, pts = None, False, []
        for x in j.path:
            if x is None:
                gap = True
            elif x < 0:
                pts.append(j.obs[-x - 1])
            else:
                if a is not None and a != x:
                    k = (a, x) if a < x else (x, a)
                    l = links.setdefault(k, {"pts": collections.defaultdict(list), "n": [0, 0], "tun": collections.Counter(), "gap": True})
                    l["n"][j.dir] += 1
                    if not gap:
                        l["gap"] = False
                    for i, o in enumerate(pts):
                        f = (i + 1) / (len(pts) + 1)
                        l["pts"][o.pt.i].append(f if k[0] == a else 1 - f)
                        if o.tun:
                            l["tun"][(o.tun, o.vni)] += 1
                a, gap, pts = x, False, []
    succ = collections.defaultdict(set)

    def reach(a, b):
        st, seen = [a], set()
        while st:
            x = st.pop()
            if x == b:
                return True
            if x not in seen:
                seen.add(x)
                st.extend(succ[x])
        return False

    nodes = []
    for (d, back, seq), n in sorted(var.items(), key=lambda kv: (kv[0][1], kv[0][0], -len(kv[0][2]), -kv[1])):
        for x in seq:
            if x not in nodes:
                nodes.append(x)
        for a, b in zip(seq, seq[1:]):
            if b not in succ[a] and not reach(b, a):
                succ[a].add(b)
    layer = {}

    def depth(n):
        if n not in layer:
            layer[n] = 0
            layer[n] = max([depth(p) + 1 for p in nodes if n in succ[p]], default=0)
        return layer[n]

    weight = collections.Counter()
    for (d, back, seq), n in var.items():
        for x in seq:
            weight[x] += n
    cols = collections.defaultdict(list)
    for n in nodes:
        cols[depth(n)].append(n)
    place = []
    for c, ns in cols.items():
        ns.sort(key=lambda n: -weight[n])
        place += [[n, c, r] for r, n in enumerate(ns)]
    return {"nodes": sorted(place), "links": [
        [a, b, [[p, round(statistics.median(v), 3)] for p, v in l["pts"].items()], l["n"],
         sorted([list(t) for t in l["tun"]], key=str), l["gap"]] for (a, b), l in links.items()]}


# --------------------------------------------------------------- findings
def f(sev, kind, title, detail, t=None, t2=None, g=None, js=()):
    return {"sev": sev, "kind": kind, "title": title, "detail": detail, "t": t, "t2": t2, "g": g, "js": list(js)}


def mark_segments(g):
    """Pair one big segment at one point with its small segments at another (TSO / LRO)."""
    by = collections.defaultdict(list)
    for j in g.js:
        if j.obs[0].proto == "TCP" and j.obs[0].plen > 0:
            by[(j.conv.i, j.dir)].append(j)
    for js in by.values():
        size = {id(j): max(o.plen for o in j.obs) for j in js}
        big = sorted((j for j in js if size[id(j)] > 1460), key=lambda j: j.obs[0].seq)
        if not big:
            continue
        seqs = [j.obs[0].seq for j in big]
        for j in js:
            s = j.obs[0].seq
            i = bisect.bisect_left(seqs, s) - 1
            while i >= 0 and i >= bisect.bisect_left(seqs, s) - 6:
                b = big[i]
                if b is not j and b.obs[0].seq < s < b.obs[0].seq + size[id(b)] and size[id(j)] < size[id(b)] \
                        and abs(b.t - j.t) < 200 * MS and {o.pt.i for o in b.obs} != {o.pt.i for o in j.obs}:
                    j.parent = b
                    j.flags.add("seg")
                    break
                i -= 1


def mark_retrans(g):
    last = {}
    for j in g.js:
        o = j.obs[0]
        if o.proto != "TCP" or (o.plen <= 1 and not o.flags & SYN):
            continue
        k = (j.conv.i, j.dir, o.seq, o.flags & SYN)
        if k in last and "seg" not in j.flags:
            j.flags.add("retx")
        last.setdefault(k, j)


def kind_of(o):
    if o.proto == "TCP":
        return "SYN" if o.flags & SYN else "data" if o.plen else "FIN/RST" if o.flags & (FIN | RST) else "ACK"
    return "%s%s" % (o.proto, o.itype if o.proto == "ICMP" else "")


def find_losses(g, points, dev):
    """Find packets that never reached the next point although others of the same traffic did."""
    through, ended, nxt = collections.Counter(), collections.defaultdict(list), collections.defaultdict(collections.Counter)
    for j in g.js:
        if j.parent is not None or j.conv.proto == "ARP":
            continue
        kd = kind_of(j.obs[0]) if j.obs[0].proto != "TCP" else "T"
        st = [(j.dir, kd) + s[:2] for s in j.stages]
        for a, b in zip(st, j.stages[1:]):
            through[a] += 1
            nxt[a][b] += 1
        through[st[-1]] += 1
        ended[st[-1]].append(j)
    out = []
    for s, js in ended.items():
        go = through[s] - len(js)
        if go < 3 or go < len(js) * 0.5:                 # if most end here, it is the endpoint or an artefact of where we captured
            continue
        q = nxt[s].most_common(1)[0][0]
        pt = points[q[0]]
        lost = [j for j in js if pt.t0 + 50 * MS < j.t < pt.t1 - 50 * MS and all(o.pt is not pt for o in j.obs)]
        if not lost:
            continue
        for j in lost:
            j.lost = q[0]
            j.flags.add("lost")
        here = points[s[2]]
        out.append(f("high" if len(lost) > 1 else "mid", "loss",
                     "%s after %s" % (cnt(len(lost), "packet") + (" disappears" if len(lost) == 1 else " disappear"), here.label),
                     "In the %s direction. %s the same way did reach %s, so either dropped between %s and %s, or missed by the capture at %s." % (
                         WAY[s[0]], cnt(go, "other packet"), pt.label, here.label, pt.label, pt.label),
                     lost[0].t, lost[-1].t, g.i, lost))
    return out


def _last_seen(js, points):
    c = collections.Counter(points[j.stages[-1][0]].label for j in js)
    return ", ".join("%s (%d)" % x for x in c.most_common(3))


def find_unanswered(g, points):
    """Requests without a reply: ICMP echo, TCP SYN and DNS."""
    end = max(j.t for j in g.js)
    slack = 50 * MS if any(p.clock.startswith("rough") for p in points) else 3 * MS
    tries, ok, label = [], [], ""
    proto = g.key[0]
    if proto == "ICMP":
        label = "ICMP echo"
        rep = collections.defaultdict(list)
        for j in g.js:
            if j.obs[0].itype == 0:
                rep[(j.conv.i, j.obs[0].seq)].append(j.t)
        for j in g.js:
            if j.obs[0].itype == 8 and end - j.t > 2 * SEC or j.obs[0].itype == 8 and rep.get((j.conv.i, j.obs[0].seq)):
                tries.append(j)
                ok.append(any(0 <= t - j.t + slack < 10 * SEC for t in rep.get((j.conv.i, j.obs[0].seq), ())))
    elif proto == "TCP":
        label = "TCP SYN"
        ans = collections.defaultdict(list)
        for j in g.js:
            o = j.obs[0]
            if o.proto != "TCP":
                continue
            if j.dir == 1 and o.flags & ACK and o.flags & (SYN | RST):
                ans[(j.conv.i, o.ack)].append(j.t)
        for j in g.js:
            o = j.obs[0]
            if o.proto == "TCP" and j.conv.back_of is None and j.dir == 0 and o.flags & SYN and not o.flags & ACK:
                a = ans.get((j.conv.i, (o.seq + 1) & 0xFFFFFFFF), ())
                if a or end - j.t > 1 * SEC:
                    tries.append(j)
                    ok.append(any(0 <= t - j.t + slack < 1 * SEC for t in a))
    elif proto == "UDP" and g.key[3] == 53:
        label = "DNS query"
        rv = collections.defaultdict(list)
        for j in g.js:
            if j.dir == 1:
                rv[(j.conv.i, (j.obs[0].pay or b"")[:2])].append(j.t)   # a client may reuse its port, so match the query id too
        for j in g.js:
            if j.dir == 0 and end - j.t > 2 * SEC:
                tries.append(j)
                ok.append(any(0 <= t - j.t + slack < 5 * SEC for t in rv.get((j.conv.i, (j.obs[0].pay or b"")[:2]), ())))
    if not tries or all(ok):
        return []
    out, i = [], 0
    bad = [j for j, k in zip(tries, ok) if not k]
    for j in bad:
        j.flags.add("noans")
    if not any(ok):
        rev = [j for j in g.js if j.dir == 1]
        out.append(f("high", "noans", "%s: no reply at all (%d sent)" % (label, len(bad)),
                     "Requests last seen at: %s. %s" % (_last_seen(bad, points),
                     "Nothing in the return direction at any capture point." if not rev else "%s in the return direction, but no reply among them." % cnt(len(rev), "packet")),
                     bad[0].t, bad[-1].t, g.i, bad))
        return out
    while i < len(tries):
        if ok[i]:
            i += 1
            continue
        k = i
        while k < len(tries) and not ok[k]:
            k += 1
        run = tries[i:k]
        until = tries[k].t if k < len(tries) else None
        dur = " (about %.1f s)" % ((until - run[0].t) / SEC) if until else ""
        out.append(f("high" if len(run) >= 3 else "mid", "outage",
                     "%s: %s unanswered%s" % (label, "%d in a row" % len(run) if len(run) > 1 else "1", dur),
                     "Other requests were answered. These were last seen at: %s." % _last_seen(run, points),
                     run[0].t, until or run[-1].t, g.i, run))
        i = k
    if len(out) > 4:
        out = [f("high", "outage", "%s: %d unanswered in %d separate periods" % (label, len(bad), len(out)),
                 "Answered: %d. Unanswered ones last seen at: %s." % (sum(ok), _last_seen(bad, points)),
                 bad[0].t, bad[-1].t, g.i, bad)]
    return out


def find_silence(g, points):
    """UDP and long TCP: stretches where the return side went quiet while the forward side kept sending."""
    if g.key[0] not in ("UDP", "TCP"):
        return []
    out = []
    for c in g.convs:
        if c.proto == "TCP" and any(j.obs[0].proto == "TCP" and j.obs[0].flags & SYN for j in c.js) and len(c.js) < 40:
            continue
        rev = [j.t for j in c.js if j.dir == 1]
        fwd = [j for j in c.js if j.dir == 0]
        if len(rev) < 5 or len(fwd) < 5:
            continue
        gaps = [b - a for a, b in zip(rev, rev[1:])]
        thr = max(6 * statistics.median(gaps), 300 * MS)
        for a, b in zip(rev, rev[1:]):
            if b - a > thr:
                mid = [j for j in fwd if a + 3 * MS < j.t < b - 3 * MS]
                if len(mid) >= 3:
                    for j in mid:
                        j.flags.add("noans")
                    out.append(f("high", "outage", "Return traffic silent for %.2f s (%s meanwhile)" % ((b - a) / SEC, cnt(len(mid), "forward packet")),
                                 "%s:%s → %s:%s. Forward packets last seen at: %s." % (c.client + c.server + (_last_seen(mid, points),)),
                                 a, b, g.i, mid))
    if len(out) > 4:
        js = [j for x in out for j in x["js"]]
        out = [f("high", "outage", "Return traffic went silent %d times" % len(out), "Longest: %.2f s." % max((x["t2"] - x["t"]) / SEC for x in out),
                 out[0]["t"], out[-1]["t2"], g.i, js)]
    return out


ICMP_ERR = {3: {0: "network unreachable", 1: "host unreachable (e.g. ARP unresolved)", 2: "protocol unreachable", 3: "port unreachable (nothing listening)",
                4: "fragmentation needed (MTU too small)", 9: "administratively prohibited", 10: "administratively prohibited",
                13: "administratively prohibited (filtered)"},
            11: {0: "TTL exceeded (loop, or TTL too low)", 1: "fragment reassembly timed out"}, 5: {}}


def find_protocol(g, points, dev):
    out = []
    errs = collections.defaultdict(list)
    rst = collections.defaultdict(list)
    retx = [j for j in g.js if "retx" in j.flags]
    for j in g.js:
        o = j.obs[0]
        sender = next((x for x in j.path if x is not None and x >= 0), None)
        if o.proto == "ICMP" and o.itype in ICMP_ERR:
            errs[(o.itype, o.icode, o.src, o.mss if o.icode == 4 else None)].append(j)
            j.flags.add("err")
        elif o.proto == "TCP" and o.flags & RST:
            rst[(j.dir, sender)].append(j)
            j.flags.add("rst")
    for (ty, co, src, mtu), js in errs.items():
        nm = ICMP_ERR[ty].get(co, "redirect" if ty == 5 else "type %d code %d" % (ty, co))
        out.append(f("low" if ty == 5 else "high", "icmp", "ICMP error: %s × %d" % (nm, len(js)),
                     "Sent by %s.%s" % (src, " Usable MTU: %d." % mtu if mtu else ""), js[0].t, js[-1].t, g.i, js))
    for (d, s), js in rst.items():
        refused = sum(1 for j in js if j.obs[0].flags & ACK and j.obs[0].seq == 0)
        who = dev.list[s]["name"] if s is not None else "?"
        side = "server" if d == 1 else "client"
        out.append(f("mid" if d == 1 or refused else "low", "rst",
                     "TCP RST × %d (%s)" % (len(js), WAY[d]),
                     "From the %s side. Sender as seen by the capture: %s.%s" % (side, who, " Connections refused: %d." % refused if refused else ""),
                     js[0].t, js[-1].t, g.i, js))
    if retx:
        n = sum(1 for j in g.js if j.obs[0].proto == "TCP" and (j.obs[0].plen > 1 or j.obs[0].flags & SYN))
        out.append(f("mid" if len(retx) >= 3 and len(retx) > n * 0.01 else "low", "retx", "TCP retransmission × %d" % len(retx),
                     "%.1f%% of data and SYN segments. Forward %d / return %d." % (100 * len(retx) / max(1, n), sum(j.dir == 0 for j in retx), sum(j.dir == 1 for j in retx)),
                     retx[0].t, retx[-1].t, g.i, retx))
    return out


def segments(g, points):
    """Time taken between neighbouring capture points."""
    acc = collections.defaultdict(list)
    for j in g.js:
        if j.parent is not None:
            continue
        for a, b, s, u in zip(j.obs, j.obs[1:], j.stages, j.stages[1:]):
            acc[(j.conv.back_of is not None, j.dir, s, u)].append((b.t - a.t, j))
    segs, slow = [], []
    for (back, d, s, u), v in acc.items():
        x = sorted(t for t, _ in v)
        med, mx = statistics.median(x), x[-1]
        same = points[s[0]].off == points[u[0]].off and (points[s[0]].host == points[u[0]].host or points[s[0]].off == 0)
        segs.append([int(back), d, list(s), list(u), len(x), int(med), int(x[int(len(x) * 0.95)]) if len(x) > 1 else int(med), int(mx), same])
        if len(x) >= 10 and mx > 10 * max(med, 0.05 * MS) and mx > 5 * MS:
            hit = [j for t, j in v if t > 10 * max(med, 0.05 * MS) and t > 5 * MS]
            slow.append(f("mid", "slow", "Slow between %s → %s (max %.1f ms)" % (points[s[0]].label, points[u[0]].label, mx / MS),
                          "%s direction. Normally %.3f ms; %d of %d packets were slow." % (WAY[d].capitalize(), med / MS, len(hit), len(x)), hit[0].t, hit[-1].t, g.i, hit))
    segs.sort(key=lambda r: (r[0], r[1], -r[4]))
    g.segs = segs
    return slow


def find_mac_moves(points, journeys, groups):
    """Where the MAC behind an IP changed: a failover or a duplicate IP."""
    seq = collections.defaultdict(list)
    for p in points:
        for o in p.obs:
            if o.arp and o.arp[2] != "0.0.0.0":
                seq[("arp", p.i, o.arp[2])].append((o.t, o.arp[1]))
            elif o.src and o.src not in ("::", "0.0.0.0") and o.smac and o.ttl and not o.smac.startswith(VDR_MAC):
                seq[("ip", p.i, o.src, o.ttl, o.dmac, o.vlan, o.vni, o.sport if o.proto == "TCP" and o.sport < 1024 else None)].append((o.t, o.smac))
    ev = collections.defaultdict(list)
    for k, v in seq.items():
        v.sort()
        ch = [(b[0], a[1], b[1]) for a, b in zip(v, v[1:]) if a[1] != b[1]]
        if ch:
            ev[k[2]].append(ch)
    out = []
    for ip, lists in ev.items():
        ch = min(lists, key=lambda c: c[0][0])
        most = max(len(c) for c in lists)
        g = next((x.i for x in groups if ip in x.key[1:3]), None)
        if g is None:
            g = next((j.conv.group.i for j in journeys if any(ip in (o.src, o.dst) for o in j.obs)), None)
        t, a, b = ch[0]
        if most >= 4:
            out.append(f("high", "dupip", "MAC of %s keeps flipping (%d times)" % (ip, most),
                         "%s and %s. Duplicate IP, or repeated failover." % (a, b), t, max(c[-1][0] for c in lists), g))
        else:
            out.append(f("mid", "macmove", "MAC of %s changed" % ip,
                         "%s → %s. Failover or a path change." % (a, b), t, None, g))
    return out


def find_arp(points, groups):
    out = []
    for g in groups:
        if g.key[0] != "ARP":
            continue
        req = [j for j in g.js if j.obs[0].itype == 1 and j.obs[0].arp[2] not in (j.obs[0].arp[4], "0.0.0.0")]
        by = collections.defaultdict(list)
        for j in req:
            by[j.obs[0].arp[4]].append(j)
        for ip, js in by.items():
            if len(js) >= 3 and not any(j.obs[0].itype == 2 and j.obs[0].arp[2] == ip for j in g.js):
                for j in js:
                    j.flags.add("noans")
                out.append(f("mid", "noarp", "ARP for %s unanswered (%d times)" % (ip, len(js)),
                             "Asked by %s. The target may be down or on another VLAN." % js[0].obs[0].arp[2], js[0].t, js[-1].t, g.i, js))
    return out


class Result:
    pass


def analyze(points, names=None, clock=True):
    r = Result()
    r.points, r.notes = points, []
    n = payload_len(points)
    if n < 32:
        r.notes.append("Some packets were cut short, so payloads were compared on their first %s only." % cnt(n, "byte"))
    keys = {id(o): ident(o, n) for p in points for o in p.obs}
    if clock and len(points) > 1:
        align_clocks(points, keys, r.notes)
    for p in points:
        p.obs.sort(key=lambda o: (o.t, o.no))
        if p.obs:
            p.t0, p.t1 = p.obs[0].t, p.obs[-1].t
    js = build_journeys(points, keys)
    settle_order(js)
    r.dev = Devices(names or {})
    r.dev.learn(points, js)
    learn_anycast(js, r.dev)
    learn_aliases(js, r.dev)
    for j in js:
        build_path(j, r.dev)
    r.dev.finish(js)
    r.convs = build_convs(js)
    link_proxies(r.convs, r.dev)
    r.groups = build_groups(r.convs)
    r.findings = []
    for g in r.groups:
        mark_segments(g)
        mark_retrans(g)
        r.findings += find_losses(g, points, r.dev)
        r.findings += find_unanswered(g, points)
        r.findings += find_silence(g, points)
        r.findings += find_protocol(g, points, r.dev)
        r.findings += segments(g, points)
        r.findings += find_tcp(g)
        r.findings += find_tls(g)
        r.findings += find_dns(g)
        g.graph = build_graph(g)
    r.findings += find_arp(points, r.groups)
    r.findings += find_mac_moves(points, js, r.groups)
    r.findings += find_bgp(r.convs)
    r.findings += find_bfd(r.convs)
    rank = {"high": 0, "mid": 1, "low": 2}
    r.findings.sort(key=lambda x: (rank[x["sev"]], x["t"] or 0))
    r.journeys = js
    for i, j in enumerate(js):
        j.i = i
    return r

# ------------------------------------------------------------------ tcp.py
# Per-connection TCP figures: network round trip, server response time, stalls, MSS and MTU trouble.


def _rel(a, b):
    """a - b on the 32-bit sequence circle."""
    return (a - b + 0x80000000 & 0xFFFFFFFF) - 0x80000000


def tcp_conv(c):
    """Figures for one connection. Times come from a single capture point, so clock skew does not matter."""
    js = [j for j in c.js if j.obs[0].proto == "TCP" and j.parent is None]
    if not js:
        return None
    at = collections.defaultdict(list)                   # point -> [(journey, first, last time there)]
    for j in js:
        t = {}
        for o in j.obs:
            a = t.setdefault(o.pt.i, [o.t, o.t])
            a[0], a[1] = min(a[0], o.t), max(a[1], o.t)
        for p, (a, b) in t.items():
            at[p].append((j, a, b))
    best = None
    for p, ev in at.items():
        ev.sort(key=lambda x: x[1])
        syn = ans = rs = rc = None
        for j, a, b in ev:
            o = j.obs[0]
            if j.dir == 0 and o.flags & SYN and not o.flags & ACK and ans is None:
                syn = (b, o.seq)
            elif j.dir == 1 and o.flags & SYN and o.flags & ACK and syn and ans is None and o.ack == (syn[1] + 1) & 0xFFFFFFFF:
                rs, ans = max(0, a - syn[0]), b
            elif j.dir == 0 and ans is not None and rc is None and not o.flags & (SYN | RST) and "retx" not in j.flags:
                rc = max(0, a - ans)
        k = (rs is None, rs or 0, -len(ev))              # the point closest to the server separates server and network best
        if best is None or k < best[0]:
            best = (k, p, ev, rs, rc)
    _, p, ev, rs, rc = best
    waits, ask = [], None
    for j, a, b in ev:
        o = j.obs[0]
        if o.plen <= 1:                                  # keep-alives carry at most one byte
            continue
        if j.dir == 0:
            ask = (b, "retx" in j.flags or ask is not None and ask[1])
        elif ask is not None:
            if not ask[1] and "retx" not in j.flags and a >= ask[0]:
                waits.append((max(0, a - ask[0] - (rs or 0)), j))
            ask = None
    stall, zero, end = [0, 0], [None, None], ev[-1][1]
    for j, a, b in ev:
        o, d = j.obs[0], j.dir
        if o.flags & (SYN | FIN | RST):
            continue
        if o.win == 0 and zero[d] is None:
            zero[d] = a
        elif o.win and zero[d] is not None:
            stall[d] += a - zero[d]
            zero[d] = None
    for d in (0, 1):
        if zero[d] is not None:
            stall[d] += end - zero[d]
    mss, clamp = [None, None], []
    for j in js:
        if j.obs[0].flags & SYN:
            v = [o.mss for o in j.obs if o.mss]
            if v:
                mss[j.dir] = v[-1]
                if v[0] != v[-1] and (j.dir, v[0], v[-1]) not in [x[:3] for x in clamp]:
                    clamp.append((j.dir, v[0], v[-1], j))
    seen = [0, 0]
    for j in js:
        o = j.obs[0]
        if o.plen > 1 and "retx" not in j.flags:
            seen[j.dir] += o.plen
    fl = [j.obs[0].flags for j in js]
    return {"c": c, "pt": p, "rs": rs, "rc": rc, "waits": waits, "stall": stall, "mss": mss, "clamp": clamp, "bytes": seen,
            "retx": sum("retx" in j.flags for j in js), "hole": mtu_hole(js),
            "end": "RST" if any(x & RST for x in fl) else "FIN" if any(x & FIN for x in fl) else "open"}


def mtu_hole(js):
    """Large segments that are sent again and again and never acknowledged, while smaller ones get through."""
    for d in (0, 1):
        data = [j for j in js if j.dir == d and j.obs[0].plen > 1]
        acks = [j for j in js if j.dir != d and j.obs[0].flags & ACK]
        if not data or not acks:
            continue
        base = data[0].obs[0].seq
        top = max(_rel(j.obs[0].ack, base) for j in acks)
        tries = collections.defaultdict(list)
        for j in data:
            if _rel(j.obs[0].seq, base) + j.obs[0].plen > top:
                tries[j.obs[0].seq].append(j)
        done = max((j.obs[0].plen for j in data if _rel(j.obs[0].seq, base) + j.obs[0].plen <= top), default=0)
        for v in tries.values():
            size = v[-1].obs[0].plen
            if len(v) >= 3 and size >= 500 and size > done and any(a.t > v[1].t for a in acks):
                return d, size, done, v
    return None


def find_tcp(g):
    g.tcp = [x for x in map(tcp_conv, g.convs) if x]
    out = []
    for s in g.tcp:
        if s["hole"]:
            d, size, done, v = s["hole"]
            out.append(f("high", "mtu", "Possible MTU black hole (%s)" % WAY[d],
                         "A segment with %d bytes of data was sent %d times and never acknowledged; the largest that got through had %d. "
                         "Check the MTU of tunnels and whether ICMP \"fragmentation needed\" is filtered." % (size, len(v), done),
                         v[0].t, v[-1].t, g.i, v))
    slow = [] if g.key[3] == 179 else [(w, j, s) for s in g.tcp for w, j in s["waits"] if w >= 500 * MS and w > 4 * ((s["rs"] or 0) + (s["rc"] or 0))]
    if slow:
        w, j, s = max(slow, key=lambda x: x[0])
        net = "" if s["rs"] is None or s["rc"] is None else " The network round trip is only %.2f ms." % ((s["rs"] + s["rc"]) / MS)
        out.append(f("mid" if len(slow) >= 3 or w >= 2 * SEC else "low", "server", "Slow server response × %d (max %.2f s)" % (len(slow), w / SEC),
                     "From the end of a request to the first byte of the answer, network time taken off.%s "
                     "The time is spent in the server or behind it, unless the request waits on purpose (long polling)." % net,
                     min(x[1].t for x in slow), max(x[1].t for x in slow), g.i, sorted((x[1] for x in slow), key=lambda j: j.t)))
    cl = collections.defaultdict(list)
    for s in g.tcp:
        for d, a, b, j in s["clamp"]:
            cl[(d, a, b)].append(j)
    for (d, a, b), v in cl.items():
        out.append(f("low", "mss", "MSS rewritten on the way: %d → %d (%s)" % (a, b, WAY[d]),
                     "A device on the path lowers the segment size, normally to fit a tunnel. %s." % cnt(len(v), "connection"), v[0].t, v[-1].t, g.i, v))
    zero = [j for j in g.js if j.obs[0].proto == "TCP" and j.obs[0].win == 0 and not j.obs[0].flags & (SYN | FIN | RST)]
    for d in (0, 1):
        z = [j for j in zero if j.dir == d]
        if z:
            total = sum(s["stall"][d] for s in g.tcp)
            out.append(f("mid" if len(z) >= 3 or total >= 200 * MS else "low", "zerowin", "TCP zero window × %d (%s)" % (len(z), WAY[d]),
                         "The %s side is not reading its data fast enough. The other side had to stop sending for %.3f s in total." % (
                             ("client", "server")[d], total / SEC), z[0].t, z[-1].t, g.i, z))
    return out


def tcp_rows(g):
    """One row per connection for the page. Times in microseconds."""
    us = lambda t: None if t is None else round(t / 1000, 1)
    idx = {c.i: k for k, c in enumerate(g.convs)}
    rows = []
    for s in g.tcp[:1000]:
        w = sorted(x for x, _ in s["waits"])
        rows.append([idx[s["c"].i], int(s["c"].back_of is not None), s["pt"], us(s["rc"]), us(s["rs"]), len(w),
                     us(statistics.median(w)) if w else None, us(w[-1]) if w else None, s["retx"], us(s["stall"][0]), us(s["stall"][1]),
                     s["mss"][0], s["mss"][1], s["bytes"][0], s["bytes"][1], s["end"]])
    return rows

# ----------------------------------------------------------------- apps.py
# TLS handshakes, DNS answers, BGP and BFD sessions. decode() calls the parsers and keeps only the few fields needed (Obs.app).

TLS_DATA, TLS_ALERT13 = ("TLS", ((23, 0),)), ("TLS", ((23, 19),))      # shared, as most packets of a TLS connection look like this
TLS_ALERT = {0: "close notify", 10: "unexpected message", 20: "bad record MAC", 22: "record overflow", 40: "handshake failure", 42: "bad certificate",
             43: "unsupported certificate", 44: "certificate revoked", 45: "certificate expired", 46: "certificate unknown", 47: "illegal parameter",
             48: "unknown CA", 49: "access denied", 50: "decode error", 51: "decrypt error", 70: "protocol version", 71: "insufficient security",
             80: "internal error", 86: "inappropriate fallback", 90: "user canceled", 109: "missing extension", 110: "unsupported extension",
             112: "unrecognized name", 113: "bad certificate status", 115: "unknown PSK identity", 116: "certificate required", 120: "no application protocol"}
TLS_HINT = {40: "No cipher, group or signature both sides accept, or a client certificate was required.", 42: "The certificate could not be used.",
            43: "The certificate type is not accepted.", 44: "The certificate has been revoked.", 45: "The certificate has expired. Check the clocks too.",
            46: "The certificate was rejected.", 48: "The issuing CA is not trusted by the side that sent the alert, or an intermediate certificate is missing.",
            70: "The two sides have no TLS version in common.", 71: "The other side offers only weak ciphers.", 80: "Look in the log of the side that sent it.",
            112: "The server has no site for the requested name (SNI).", 116: "The server wants a client certificate and got none.",
            120: "The two sides have no application protocol (ALPN) in common."}
DNS_TYPE = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 35: "NAPTR", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
DNS_RCODE = {1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED", 9: "NOTAUTH"}
DNS_HINT = {1: "The server did not understand the query.", 2: "The server could not get an answer itself. Check its forwarders and DNSSEC.",
            4: "The server does not support this kind of query.", 5: "The server does not serve this client or this zone.", 9: "The server is not responsible for the zone."}
BGP_TYPE = {1: "OPEN", 2: "UPDATE", 3: "NOTIFICATION", 4: "KEEPALIVE", 5: "ROUTE-REFRESH"}
BGP_ERR = {1: "Message Header Error", 2: "OPEN Message Error", 3: "UPDATE Message Error", 4: "Hold Timer Expired", 5: "Finite State Machine Error", 6: "Cease",
           (2, 1): "Unsupported Version", (2, 2): "Bad Peer AS", (2, 3): "Bad BGP Identifier", (2, 4): "Unsupported Optional Parameter", (2, 5): "Authentication Failure",
           (2, 6): "Unacceptable Hold Time", (2, 7): "Unsupported Capability", (6, 1): "Maximum Number of Prefixes Reached", (6, 2): "Administrative Shutdown",
           (6, 3): "Peer De-configured", (6, 4): "Administrative Reset", (6, 5): "Connection Rejected", (6, 6): "Other Configuration Change",
           (6, 7): "Connection Collision Resolution", (6, 8): "Out of Resources", (6, 9): "Hard Reset", (6, 10): "BFD Down"}
BFD_PORTS = {3784, 4784, 6784, 7784}
BFD_STATE = ("AdminDown", "Down", "Init", "Up")
BFD_DIAG = {0: "no reason given", 1: "Control Detection Time Expired", 2: "Echo Function Failed", 3: "Neighbor Signaled Session Down", 4: "Forwarding Plane Reset",
            5: "Path Down", 6: "Concatenated Path Down", 7: "Administratively Down", 8: "Reverse Concatenated Path Down"}


def _u16(d, p):
    return d[p] << 8 | d[p + 1]


def _clean(b):
    return "".join(chr(c) if 33 <= c < 127 else "?" for c in b)


# ----- parsers. They get what is left of the frame and may raise IndexError, which means "not (all) there"
def app_tcp(o, d):
    """Interpret a TCP segment that starts with a TLS record or a BGP message, or DNS over TCP."""
    c = d[0]
    try:
        if 20 <= c <= 23 and d[1] == 3 and d[2] <= 4:
            if c == 23:
                return TLS_ALERT13 if _u16(d, 3) == 19 else TLS_DATA
            return _tls(d)
        if o.sport == 179 or o.dport == 179:
            return _bgp(d)
        if (o.sport == 53 or o.dport == 53) and len(d) > 14:
            return _dns(d[2:])
    except IndexError:
        pass
    return None


def app_udp(o, d):
    try:
        if o.dport in BFD_PORTS and len(d) >= 24 and d[0] >> 5 == 1 and d[3] >= 24:
            return ("BFD", d[1] >> 6, d[0] & 31, int.from_bytes(d[4:8], "big"), int.from_bytes(d[8:12], "big"), d[2],
                    int.from_bytes(d[12:16], "big"), int.from_bytes(d[16:20], "big"))
        if o.sport == 53 or o.dport == 53:
            return _dns(d)
    except IndexError:
        pass
    return None


def _tls(d):
    """("TLS", events): ("ch", server name), ("sh",), ("alert", level, description), or (record type, length) when encrypted."""
    ev, p = [], 0
    while p + 5 <= len(d) and 20 <= d[p] <= 24 and d[p + 1] == 3 and d[p + 2] <= 4:
        ty, ln = d[p], _u16(d, p + 3)
        b = d[p + 5:p + 5 + ln]
        if ty == 21 and ln == 2 and len(b) == 2:
            ev.append(("alert", b[0], b[1]))
        elif ty == 22 and len(b) >= 4 and b[0] in (1, 2) and b[1] == 0:
            ev.append(("ch", _sni(b)) if b[0] == 1 else ("sh",))
        else:
            ev.append((ty, ln))
        p += 5 + ln
    return ("TLS", tuple(ev)) if ev else None


def _sni(b):
    try:
        p = 38                                           # type, length, version, random
        p += 1 + b[p]
        p += 2 + _u16(b, p)
        p += 1 + b[p]
        end = p + 2 + _u16(b, p)
        p += 2
        while p + 4 <= end:
            ty, ln = _u16(b, p), _u16(b, p + 2)
            if ty == 0:
                n = _u16(b, p + 7)
                return _clean(b[p + 9:p + 9 + n]) if len(b) >= p + 9 + n else None
            p += 4 + ln
    except IndexError:                                   # cut short, or the name is in the next segment
        pass
    return None


def _dns(d):
    """("DNS", id, is a response, rcode, type, name, answers)"""
    if len(d) < 12 or d[2] & 0x78:                       # queries only, no updates or notifies
        return None
    name, p, ty = [], 12, None
    if _u16(d, 4):
        try:
            while d[p]:
                if d[p] > 63 or p + 1 + d[p] > len(d):
                    raise IndexError
                name.append(_clean(d[p + 1:p + 1 + d[p]]))
                p += 1 + d[p]
            ty = _u16(d, p + 1)
        except IndexError:                               # cut short
            name = []
    return ("DNS", _u16(d, 0), d[2] >> 7, d[3] & 15, ty, ".".join(name).lower(), _u16(d, 6))


def _bgp(d):
    """("BGP", messages): (type, a, b), where a and b are the error code and subcode, or the AS and hold time of an OPEN."""
    out, p = [], 0 if d[:16] == b"\xff" * 16 else d.find(b"\xff" * 16)
    while p >= 0 and p + 19 <= len(d) and d[p:p + 16] == b"\xff" * 16:
        ln, ty = _u16(d, p + 16), d[p + 18]
        if ln < 19 or ty not in BGP_TYPE:
            break
        a = b = None
        if ty == 3 and p + 21 <= len(d):
            a, b = d[p + 19], d[p + 20]
        elif ty == 1 and p + 24 <= len(d):
            a, b = _u16(d, p + 20), _u16(d, p + 22)
        out.append((ty, a, b))
        p += ln
    return ("BGP", tuple(out)) if out else None


def bgp_err(a, b):
    if a is None:
        return "reason cut off"
    return BGP_ERR.get(a, "code %d" % a) + (" / " + BGP_ERR.get((a, b), "subcode %d" % b) if b else "")


def app_text(a):
    """Short description for the packet list, or None."""
    if a is None or a in (TLS_DATA, TLS_ALERT13):
        return None
    if a[0] == "TLS":
        nm = {20: "ChangeCipherSpec", 21: "encrypted alert", 22: "handshake", 23: "data", 24: "heartbeat"}
        s = [("ClientHello" + ("  " + e[1] if e[1] else "")) if e[0] == "ch" else "ServerHello" if e[0] == "sh" else
             "alert: " + TLS_ALERT.get(e[2], "code %d" % e[2]) if e[0] == "alert" else nm[e[0]] for e in a[1]]
        return "TLS " + ", ".join(x for i, x in enumerate(s) if not i or x != s[i - 1])
    if a[0] == "DNS":
        q = " ".join(x for x in (DNS_TYPE.get(a[4], "" if a[4] is None else "type %d" % a[4]), a[5]) if x)
        return "DNS %s  %s" % ("query" if not a[2] else DNS_RCODE.get(a[3], "rcode %d" % a[3]) if a[3] else "answer (%d)" % a[6], q)
    if a[0] == "BGP":
        s = [BGP_TYPE[t] + (": " + bgp_err(x, y) if t == 3 else "  AS %d, hold time %d s" % (x, y) if t == 1 and x is not None else "") for t, x, y in a[1]]
        return "BGP " + ", ".join(x for i, x in enumerate(s) if not i or x != s[i - 1])
    return "BFD %s%s" % (BFD_STATE[a[1]], "  " + BFD_DIAG.get(a[2], "diag %d" % a[2]) if a[2] else "")


def app_of(j, kind):
    """What the packet carries, from any capture point that has it."""
    return next((o.app for o in j.obs if o.app and o.app[0] == kind), None)


def _some(names, n=3):
    names = list(dict.fromkeys(x for x in names if x))
    return ", ".join(names[:n]) + (" and %d more" % (len(names) - n) if len(names) > n else "")


# ----- TLS
def tls_conv(c):
    """How the TLS handshake of one connection ended: None (no ClientHello), or (outcome, side, alert, packets, name, seconds)."""
    ch = sni = sh = None
    srv, cli12, last = [], None, None                    # server payload after the ClientHello, the client's TLS 1.2 key exchange, warning alert
    end = c.js[-1].t
    for j in c.js:
        o = j.obs[0]
        if o.proto != "TCP" or j.parent is not None:
            continue
        app = app_of(j, "TLS")
        ev = app[1] if app else ()
        if ch is None:
            hit = next((e for e in ev if e[0] == "ch"), None)
            if hit:                                      # also gives the direction when the connection setup was not captured
                ch, sni, me, nxt = j, hit[1], j.dir, o.ack
            continue
        side = "client" if j.dir == me else "server"
        for e in ev:
            if e[0] == "alert" and (e[1] == 2 or e[2] in (40, 42, 43, 44, 45, 46, 48, 70, 80)):
                return "alert", side, e[2], [ch, j], sni, 0
            if e[0] == "alert" and e[2]:
                last = (side, e[2], j)
        if side == "server" and o.plen > 0 and "retx" not in j.flags:
            if not srv and not ev and not o.cut and o.seq == nxt and o.pay and not 20 <= o.pay[0] <= 24:
                return "nottls", side, None, [ch, j], sni, 0
            srv.append(j)
            sh = sh or j
            if cli12:
                return "ok", None, None, [], sni, 0
        elif side == "client" and sh and o.plen > 0 and "retx" not in j.flags:
            if ev == TLS_ALERT13[1] and not cli12:
                return "refused", side, None, [ch, j], sni, 0
            if any(e[0] == 22 for e in ev) and not any(e[0] == 23 for e in ev):
                cli12 = cli12 or j                       # fine once the server answers it
            elif any(e[0] != 20 for e in ev) or not ev:
                return "ok", None, None, [], sni, 0
        if o.flags & (FIN | RST) and "retx" not in j.flags:
            wait = (j.t - ch.t) / SEC
            if last:
                return "alert", last[0], last[1], [ch, last[2]], sni, 0
            if not srv and side == "client" and wait >= 1:
                return "silent", side, None, [ch, j], sni, wait
            if cli12 and side == "client":               # the client left before the server finished: nothing to blame on TLS
                return "ok", None, None, [], sni, 0
            return "closed", side, "key exchange" if cli12 else "ServerHello" if sh else "ClientHello", [ch, j], sni, wait
    if ch is None:
        return None
    if not srv and end - ch.t >= 3 * SEC and any(j.dir != me for j in c.js):
        return "silent", None, None, [ch], sni, (end - ch.t) / SEC
    return "ok", None, None, [], sni, 0


def find_tls(g):
    if g.key[0] != "TCP":
        return []
    res = [x for x in map(tls_conv, g.convs) if x]
    bad = collections.defaultdict(list)
    for x in res:
        if x[0] != "ok":
            bad[x[:3]].append(x)
            x[3][-1].flags.add("tlserr")
    good, out = sum(x[0] == "ok" for x in res), []
    for (what, side, why), v in bad.items():
        n, js = len(v), sorted((j for x in v for j in x[3]), key=lambda j: j.t)
        if what == "alert":
            t = "TLS handshake failed: %s × %d (alert from the %s)" % (TLS_ALERT.get(why, "alert %d" % why), n, side)
            d = TLS_HINT.get(why, "")
        elif what == "refused":
            t = "TLS handshake refused by the client × %d" % n
            d = "The client answered the ServerHello with an encrypted alert. TLS 1.3 hides the reason; most often the client does not trust the certificate or the name does not match (a monitoring probe can look the same). Look in the log of the client."
        elif what == "nottls":
            t, d = "The server does not speak TLS on this port × %d" % n, "The ClientHello was answered with something that is not TLS."
        elif what == "silent":
            t = "TLS ClientHello not answered × %d" % n
            d = "The TCP connection was open, but nothing came back for up to %.1f s. A large ClientHello may not fit the path MTU, or something on the way or the server drops it." % max(x[5] for x in v)
        else:
            t = "TLS handshake cut off by the %s after the %s × %d" % (side, why, n)
            d = "The connection was closed without an alert. " + ("A firewall that filters by server name, or a server without a site for the name, does this too." if why == "ClientHello" and side == "server" else
                                                                "Look in the log of the %s." % side)
        nm = _some(x[4] for x in v)
        d += (" Server name: %s." % nm if nm else "") + (" %s to the same service succeeded." % cnt(good, "other handshake") if good else "")
        out.append(f("high" if n >= 3 or not good else "mid", "tls", t, d.strip(), js[0].t, js[-1].t, g.i, js))
    return out


# ----- DNS
def find_dns(g):
    if g.key[3] != 53:
        return []
    ans = [(j, a) for j in g.js for a in [app_of(j, "DNS")] if a and a[2]]
    ok = [(j, a[5]) for j, a in ans if not a[3]]
    good = {n for _, n in ok}
    by, out = collections.defaultdict(list), []
    for j, a in ans:
        if a[3]:
            by[a[3]].append((j, a))

    def tried(j, n):
        """A name completed from the search list, or the bare name before that: normal as long as one of the tries is answered."""
        part = n.split(".")
        return n.endswith(".arpa") or any(".".join(part[:k]) in good for k in range(1, len(part))) or any(
            abs(i.t - j.t) < 2 * SEC and m.split(".")[0] == part[0] and part[0] != "www" for i, m in ok)
    for rc, v in by.items():
        kinds = [("", v)]
        if rc == 3:
            soft = [x for x in v if tried(x[0], x[1][5])] if len(v) < 5000 else []
            ids = {id(x[0]) for x in soft}
            kinds = [("", [x for x in v if id(x[0]) not in ids]), ("soft", soft)]
        for soft, w in kinds:
            if not w:
                continue
            js = [j for j, _ in w]
            names = _some("%s %s" % (DNS_TYPE.get(a[4], ""), a[5]) if a[5] else "" for _, a in w)
            if not soft:
                for j in js:
                    j.flags.add("dnserr")
            hint = DNS_HINT.get(rc, "") if rc != 3 else "The server says these names do not exist." if not soft else \
                "Normal: reverse lookups, or names tried with a search suffix, where another try was answered."
            sev = "low" if soft else "mid" if rc == 3 or ok else "high"
            out.append(f(sev, "dns", "DNS %s × %d%s" % (DNS_RCODE.get(rc, "rcode %d" % rc), len(w), " (reverse lookups or search suffixes)" if soft else ""),
                         "%s%s %s answered normally." % (names + ". " if names else "", hint, cnt(len(ok), "query").replace("querys", "queries")), js[0].t, js[-1].t, g.i, js))
    return out


# ----- BGP
def _bgp_up(c, msg):
    """When the session was up: both sides have sent a KEEPALIVE or an UPDATE (or the one side that was captured)."""
    first = {}
    for j, m in msg:
        if m[0] in (2, 4):
            first.setdefault(j.dir, j.t)
    return max(first.values()) if first and set(first) == {j.dir for j, _ in msg} else None


def find_bgp(convs):
    """Sessions that ended, and when the next one between the same peers was up."""
    ses, out = collections.defaultdict(list), []
    for c in convs:
        if c.proto != "TCP" or 179 not in (c.client[1], c.server[1]):
            continue
        msg = [(j, m) for j in c.js for a in [app_of(j, "BGP")] if a and "retx" not in j.flags for m in a[1]]
        if msg:
            ses[frozenset((c.client[0], c.server[0]))].append((c, msg, _bgp_up(c, msg)))
    for v in ses.values():
        v.sort(key=lambda x: x[1][0][0].t)
        found = collections.OrderedDict()                # the same end again and again is one finding
        for c, msg, up in v:
            ip = (c.client[0], c.server[0])
            note = next(((j, m) for j, m in msg if m[0] == 3), None)
            fin = next((j for j in c.js if j.obs[0].proto == "TCP" and j.obs[0].flags & (FIN | RST)), None)
            j = note[0] if note else msg[-1][0]
            later = [x for x in v if x[0] is not c and x[1][0][0].t > j.t]
            back = min((x[2] for x in later if x[2] is not None), default=None)
            d, sev = "", "high"
            if note:
                _, a, b = note[1]
                if (a, b) == (6, 7) or a == 6 and up is None and any(x[2] is not None for x in v if x[0] is not c and x[1][0][0].t <= j.t + SEC):
                    continue                             # both sides connected at once: one connection is dropped on purpose
                title = "BGP session closed: %s (sent by %s)" % (bgp_err(a, b), ip[j.dir])
                if a == 6 and b in (2, 3, 4, 6, 9):
                    sev = "mid"
                elif a == 4:
                    w = [i.t for i, m in msg if i.dir != j.dir and i.t < j.t]
                    d = "%s had heard nothing for the whole hold time. " % ip[j.dir] + (
                        "The last BGP message from %s in the capture was %.1f s earlier. " % (ip[1 - j.dir], (j.t - w[-1]) / SEC) if w else "No BGP message from %s was captured. " % ip[1 - j.dir])
            elif up is not None and back is not None and (fin is None or back < fin.t):
                title = "BGP session went quiet and was replaced by a new connection"
                d = "The old connection was not closed properly, as when the path or the peer fails. Counted from its last new message. "
            elif up is not None and fin:
                j = fin
                title = "BGP session closed without a NOTIFICATION (%s from %s)" % ("RST" if fin.obs[0].flags & RST else "FIN", ip[fin.dir])
                d = "The router or its BGP process may have stopped, or a device on the way closed the connection. "
            else:
                continue
            j.flags.add("down")
            found.setdefault(title, []).append((sev, d, j, back, ip, c.group.i))
        for title, w in found.items():
            sev, d, j, back, ip, grp = w[-1]
            d += "Between %s and %s. " % ip + ("Established %.1f s later." % ((back - j.t) / SEC) if back is not None else "Not established again by the end of the capture.")
            if len(w) > 1:
                title, d = title + " × %d" % len(w), "The last time: " + d[0].lower() + d[1:] if d.startswith("B") else "The last time: " + d
            js = [x[2] for x in w]
            out.append(f(sev, "bgp", title, d, js[0].t, back or (js[-1].t if len(js) > 1 else None), grp if len({x[5] for x in w}) == 1 else w[0][5], js))
    return out


# ----- BFD
def _bfd_pairs(convs):
    """BFD packets per session: [(time, sender, app, journey)]. Several sessions between two addresses are told apart by discriminator."""
    by = collections.defaultdict(list)
    for c in convs:
        if c.proto == "UDP":
            for j in c.js:
                a = app_of(j, "BFD")
                if a:
                    o = j.obs[0]
                    by[(frozenset((o.src, o.dst)), o.dport)].append((j.t, o.src, o.dst, a, j))
    for (ips, _), v in by.items():
        v.sort(key=lambda x: x[0])
        seen, last, mixed = collections.defaultdict(set), {}, False
        for _, s, _, a, _ in v:
            mixed |= a[3] in seen[s] and last[s] != a[3]
            seen[s].add(a[3])
            last[s] = a[3]
        if not mixed:
            yield v
            continue
        one = collections.defaultdict(list)
        for x in v:
            if x[3][4]:
                one[frozenset(x[3][3:5])].append(x)
        yield from one.values()


def find_bfd(convs):
    out = []
    for v in _bfd_pairs(convs):
        send = collections.defaultdict(list)
        for x in v:
            send[x[1]].append(x)
        a_, b_ = v[0][1], v[0][2]
        pair = "%s ↔ %s" % (a_, b_)
        grp = v[0][4].conv.group.i
        peer = {a_: b_, b_: a_}
        for x in v:
            if x[3][1] != 3:
                x[4].flags.add("down")
        if all(x[3][1] != 3 for x in v):
            if len(v) >= 3:
                adm = any(x[3][1] == 0 for x in v)
                d = " ".join("%s sends %s." % (s, "/".join(dict.fromkeys(BFD_STATE[x[3][1]] for x in w))) for s, w in send.items())
                out.append(f("mid", "bfd", "BFD session %s: %s" % ("shut down administratively" if adm else "never up", pair),
                             d + (" Nothing from %s was captured." % peer[a_] if len(send) == 1 else ""), v[0][0], v[-1][0], grp, [x[4] for x in v]))
            continue

        def limit(s, upto):
            """Detection time for packets from s, and the gap that counts as having stopped."""
            w = [x for x in send[s] if x[0] <= upto][-20:]
            other = next((x[3][7] for x in send[peer[s]]), 0) if peer[s] in send else 0
            det = w[-1][3][5] * max(w[-1][3][6], other) * 1000
            gaps = [q[0] - p[0] for p, q in zip(w, w[1:])]
            return det, max(2 * det, SEC, 6 * statistics.median(gaps) if gaps else 0)
        ev = []                                          # (time, order, what, sender, packet)
        for s, w in send.items():
            up = False
            for i, x in enumerate(w):
                is_up = x[3][1] == 3
                if up and not is_up:
                    ev.append((x[0], 1, "down", s, x))
                elif is_up and not up:
                    ev.append((x[0], 2, "up", s, x))
                up = is_up
                if up:
                    nxt = w[i + 1][0] if i + 1 < len(w) else x[4].obs[0].pt.t1
                    if nxt - x[0] > SEC and len(w) >= 3 and nxt - x[0] > limit(s, x[0])[1]:
                        ev.append((x[0], 0, "stop", s, x))
                        up = False
        ev.sort(key=lambda e: e[:2])
        cases, cur, was = [], None, set()
        for t, _, what, s, x in ev:
            if what == "up":
                was.add(s)
                if cur:
                    cur["off"].discard(s)
                    if not cur["off"]:
                        cur["back"], cur = t, None
            elif s in was:
                if cur is None:
                    cur = {"off": set(), "ev": [], "back": None}
                    cases.append(cur)
                cur["off"].add(s)
                cur["ev"].append((t, what, s, x))
        found = []
        for c in cases:
            down = next((e for e in c["ev"] if e[1] == "down"), None)
            js = [e[3][4] for e in c["ev"]]
            t0 = (down or c["ev"][0])[0]
            back = " Up again after %.1f s." % ((c["back"] - t0) / SEC) if c["back"] is not None else " Not up again by the end of the capture."
            if down is None:
                who = list(dict.fromkeys(e[2] for e in c["ev"]))
                found.append(f("high", "bfd", "BFD packets from %s stop: %s" % (" and ".join(who), pair),
                               "The session was up until then. No packet said it went down, so the sender, or the path before this capture point, may have failed." + back.replace("Up again", "Seen again").replace("Not up again", "Not seen again"),
                               t0, c["back"], c["ev"][0][3][4].conv.group.i, js))
                continue
            t, _, s, x = down
            st, diag = x[3][1], x[3][2]
            adm = st == 0 or diag == 7
            d = "%s was the first to report %s (%s)." % (s, BFD_STATE[st], BFD_DIAG.get(diag, "diag %d" % diag))
            heard = [y for y in send.get(peer[s], ()) if y[0] < t]
            if diag == 1:
                if heard:
                    det, gap = limit(peer[s], t)[0], t - heard[-1][0]
                    d += " The last packet from %s in the capture was %.2f s earlier (detection time %.2f s)." % (peer[s], gap / SEC, det / SEC)
                    if det and gap < det * .5:
                        d += " So %s was still sending, and its packets were probably lost after %s." % (peer[s], heard[-1][4].obs[-1].pt.label)
                else:
                    d += " No packets from %s were captured, so whether it was still sending is unknown." % peer[s]
            gone = [e[2] for e in c["ev"] if e[1] == "stop" and e[2] != s]
            if gone and not c["back"]:
                d += " Packets from %s stop altogether." % gone[0]
            found.append(f("mid" if adm else "high", "bfd", "BFD session down: %s (%s)" % (pair, BFD_DIAG.get(diag, "diag %d" % diag)), d + back, t, c["back"],
                           x[4].conv.group.i, [x[4]] + [j for j in js if j is not x[4] and j.conv.group is x[4].conv.group and j.t > t]))
        if len(found) > 3:
            js = [j for x in found for j in x["js"]]
            found = [f("high", "bfd", "BFD session went down %d times: %s" % (len(found), pair), "First: " + found[0]["detail"], found[0]["t"], found[-1]["t2"] or found[-1]["t"], found[0]["g"], js)]
        out += found
    return out

# -------------------------------------------------------------- compare.py
# Compare a problem run with a good run of the same traffic.
ORDER = ("fault", "event", "path", "set", "rate")         # what to name first
MISS = 12                                                # list at most this many conversations that exist in one run only


def pair_groups(good, bad):
    """Match conversations by peers and service, then by service alone when only the client address differs."""
    left = {g.key: g for g in good}
    pairs = [(left.pop(b.key), b) for b in bad if b.key in left]
    done = {b.i for _, b in pairs}
    rest = collections.defaultdict(lambda: ([], []))
    for g in left.values():
        rest[(g.key[0],) + g.key[2:]][0].append(g)
    for b in bad:
        if b.i not in done:
            rest[(b.key[0],) + b.key[2:]][1].append(b)
    for k, (a, b) in rest.items():
        if len(a) == len(b) == 1 and k[0] != "ARP":
            pairs.append((a[0], b[0]))
    pa, pb = {a.i for a, _ in pairs}, {b.i for _, b in pairs}
    return pairs, [g for g in good if g.i not in pa], [g for g in bad if g.i not in pb]


def _usual_path(r, g, d):
    c = collections.Counter(tuple(j.path) for j in g.js if j.dir == d and j.conv.back_of is None and j.parent is None)
    if not c:
        return ""
    names = [r.dev.list[x]["name"] for x in c.most_common(1)[0][0] if x is not None and x >= 0]
    return " → ".join(n for i, n in enumerate(names) if not i or n != names[i - 1])


def _figures(r, g):
    """Comparable figures: name -> (value, kind)."""
    n = max(1, len(g.js))
    count = lambda *fl: sum(1 for j in g.js if j.flags & set(fl))
    out = {"Packets": (len(g.js), "n"), "Forward path": (_usual_path(r, g, 0), "path"), "Return path": (_usual_path(r, g, 1), "path")}
    nat = sorted({"%s %s → %s" % (what, a, b) for _, d, what, a, b, _ in nat_summary(g) if d == 0})
    out["Address translation (forward)"] = ("; ".join(nat) or "none", "set")
    tun = sorted({"%s %s" % (o.tun, "" if o.vni is None else o.vni) for j in g.js for o in j.obs if o.tun})
    out["Tunnels"] = (", ".join(x.strip() for x in tun) or "none", "set")
    for name, fl, kind in (("Lost on the way", "lost", "fault"), ("No reply", "noans", "fault"), ("ICMP errors", "err", "fault"),
                           ("TLS handshakes failed", "tlserr", "event"), ("DNS errors", "dnserr", "event"), ("BGP / BFD down", "down", "event"),
                           ("TCP RST", "rst", "rate"), ("Retransmitted", "retx", "rate")):
        k = count(fl)
        out[name] = ((k, k / n), kind)
    if getattr(g, "tcp", None):
        for name, v in (("Network round trip", [s["rs"] + s["rc"] for s in g.tcp if s["rs"] is not None and s["rc"] is not None]),
                        ("Server response", [w for s in g.tcp for w, _ in s["waits"]]),
                        ("Stopped by zero window", [sum(s["stall"]) for s in g.tcp if sum(s["stall"])])):
            if v:
                out[name + " (median)"] = (statistics.median(v), "time")
        m = sorted({"%s / %s" % tuple(x or "-" for x in s["mss"]) for s in g.tcp if all(s["mss"])})
        if m:
            out["MSS client / server"] = (", ".join(m[:4]), "set")
    for back, d, s, u, k, med, p95, mx, same in g.segs:
        if not back and k >= 3:
            nm = "%s → %s, %s" % (r.points[s[0]].label, r.points[u[0]].label, WAY[d])
            if nm not in out:
                out[nm] = (med, "time" if same else "rough")
    return out


def _show(v, kind):
    if v is None:
        return "-"
    if kind in ("time", "rough"):
        a = abs(v)
        return "%.0f µs" % (v / 1000) if a < MS else "%.2f ms" % (v / MS) if a < SEC else "%.2f s" % (v / SEC)
    if kind in ("rate", "fault", "event"):
        return "%d (%.1f%%)" % (v[0], 100 * v[1]) if v[0] else "0"
    return str(v)


def _differs(a, b, kind):
    """0 same, 1 better or neutral change, 2 worse."""
    if a is None or b is None or kind == "n":
        return 0
    if kind in ("path", "set"):
        return 2 if a and b and a != b else 0
    if kind == "event" and not (a[0] and b[0]):              # one is enough
        return 2 if b[0] else 1 if a[0] else 0
    if kind == "fault" and min(a[0], b[0]) == 0 and max(a[0], b[0]) >= 3:
        return 2 if b[0] else 1                          # a short outage counts even in a long capture
    if kind in ("rate", "fault", "event"):
        hi, lo = max(a, b, key=lambda x: x[1]), min(a, b, key=lambda x: x[1])
        if hi[0] < 2 or hi[1] < 2 * lo[1] or hi[1] - lo[1] < .01:
            return 0
        return 2 if hi is b else 1
    floor = 2 * MS if kind == "rough" else .3 * MS       # clocks of two hosts are only corrected approximately
    if abs(a - b) < floor or max(a, b) < 2 * min(a, b):
        return 0
    return 2 if b > a else 1


def compare(good, bad):
    """Return (list of differences, pairs with their table rows). Group objects are kept; serialize() turns them into indexes."""
    pairs, only_good, only_bad = pair_groups(good.groups, bad.groups)
    diffs, table = [], []
    same_points = {p.label for p in good.points} == {p.label for p in bad.points}
    for a, b in pairs:
        fa, fb, rows, worse = _figures(good, a), _figures(bad, b), [], []
        for k in list(fa) + [k for k in fb if k not in fa]:
            (x, kind), (y, kind2) = fa.get(k, (None, None)), fb.get(k, (None, None))
            kind = kind or kind2
            if kind == "event" and not (x[0] or y[0]):
                continue
            v = _differs(x, y, kind)
            if kind == "path" and (not same_points or b.key[0] == "ARP"):
                v = 0
            rows.append([k, _show(x, kind), _show(y, kind), v])
            if v == 2:
                worse.append((k, _show(x, kind), _show(y, kind), kind))
        table.append((a, b, rows))
        worse.sort(key=lambda x: ORDER.index(x[3]) if x[3] in ORDER else len(ORDER))
        if worse:
            hard = any(k in ("Lost on the way", "No reply", "ICMP errors", "TLS handshakes failed", "BGP / BFD down") for k, *_ in worse)
            head = ", ".join(k if kind in ORDER else "slower: " + k for k, _, _, kind in worse[:3])
            diffs.append({"sev": "high" if hard and b.key[0] != "ARP" else "mid", "title": "%s %s: %s%s" % (b.key[0], b.title, head, " +%d more" % (len(worse) - 3) if len(worse) > 3 else ""),
                          "detail": ". ".join("%s: %s, was %s" % (k, y, x) for k, x, y, _ in worse[:4]), "good": a, "bad": b})
    real = lambda gs: sorted((g for g in gs if g.key[0] != "ARP"), key=lambda g: -len(g.js))
    miss, new = real(only_good), real(only_bad)
    for g in miss[:MISS]:
        diffs.append({"sev": "low", "title": "Only in the good run: %s %s" % (g.key[0], g.title), "detail": "%s then, none now." % cnt(len(g.js), "packet"), "good": g, "bad": None})
    for g in new[:MISS]:
        diffs.append({"sev": "low", "title": "Only in the problem run: %s %s" % (g.key[0], g.title), "detail": "%s now, none before." % cnt(len(g.js), "packet"), "good": None, "bad": g})
    mac = lambda r: {ip: {m for m in v if not _vdr(m)} for ip, v in r.dev.ipmac.items()}
    ma, mb = mac(good), mac(bad)
    for ip in sorted(set(ma) & set(mb)):
        if ma[ip] and mb[ip] and not ma[ip] & mb[ip]:
            g = next((x for x in bad.groups if ip in x.key[1:3]), None)
            diffs.append({"sev": "mid", "title": "%s is held by another MAC" % ip, "detail": "%s, was %s. Another device answers for this address (failover, move or duplicate)." % (
                ", ".join(sorted(mb[ip])), ", ".join(sorted(ma[ip]))), "good": None, "bad": g})
    notes = []
    if not same_points:
        notes.append("The two runs were captured at different points (%s / %s), so paths and segment times are only partly comparable." % (
            ", ".join(p.label for p in good.points), ", ".join(p.label for p in bad.points)))
    if len(miss) > MISS or len(new) > MISS:
        notes.append("Conversations in one run only: %d good, %d problem. The busiest are listed." % (len(miss), len(new)))
    rank = {"high": 0, "mid": 1, "low": 2}
    diffs.sort(key=lambda x: (rank[x["sev"]], x["title"].startswith("ARP ")))
    return diffs, table, notes

# ---------------------------------------------------------------- share.py
# Things to hand to other people: a pcapng cut down to the problems, and an anonymized report.


# ----- packets around the problems
def _block(ty, body):
    body += b"\0" * (-len(body) % 4)
    n = struct.pack("<I", len(body) + 12)
    return struct.pack("<I", ty) + n + body + n


def _opts(items):
    out = b""
    for code, v in items:
        v = v.encode("utf-8")[:60000] if isinstance(v, str) else v
        out += struct.pack("<HH", code, len(v)) + v + b"\0" * (-len(v) % 4)
    return out + struct.pack("<HH", 0, 0)


def extract(r, path, around):
    """Write the original packets around each finding, with the findings as packet comments. Returns (packets, findings)."""
    finds = [x for x in r.findings if x["sev"] != "low"] or r.findings
    if not finds:
        return 0, 0
    home = {id(o): j for j in r.journeys for o in j.obs}
    span = collections.defaultdict(list)                 # group -> time windows
    for x in finds:
        if x["t"] is not None:
            span[x["g"]].append((x["t"] - around, (x["t2"] or x["t"]) + around))
    marks = collections.defaultdict(list)
    for x in finds:
        head = "pcap-path %s: %s" % (SEV[x["sev"]], x["title"])
        for n, j in enumerate(x["js"]):
            for o in j.obs:
                marks[id(o)].append(head if n else head + ". " + x["detail"])
    every = [w for v in span.values() for w in v]
    want = collections.defaultdict(dict)                 # file -> frame number -> (time, comments)
    for p in r.points:
        for o in p.obs:
            rep = o.same or o
            j = home.get(id(rep))
            wins = every if o.proto == "ARP" else span.get(j.conv.group.i, ()) if j else ()
            if any(a <= o.t <= b for a, b in wins) or id(rep) in marks:
                want[p.path][o.no] = (o.t, marks.get(id(rep), []) if o.same is None else [])
    ifs, blocks, body = {}, [], []
    label = {}
    for p in r.points:
        label.setdefault(p.path, []).append(p)
    for f_, nos in want.items():
        for rec in read_capture(f_):
            no, t, orig, data, link = rec[:5]
            if no not in nos:
                continue
            if (f_, link) not in ifs:
                ps = label[f_]
                ifs[(f_, link)] = len(ifs)
                blocks.append(_block(1, struct.pack("<HHI", link, 0, 0) + _opts([
                    (2, ", ".join(p.label for p in ps)), (3, "%s, clock %+.3f ms against the reference (not corrected here)" % (os.path.basename(f_), ps[0].off / 1e6)),
                    (9, b"\x09")])))
            when, notes = nos[no]
            notes = list(rec[5] or () if len(rec) > 5 else ()) + notes
            body.append((when, len(body), _block(6, struct.pack("<IIIII", ifs[(f_, link)], t >> 32, t & 0xFFFFFFFF, len(data), orig) +
                                                 data + b"\0" * (-len(data) % 4) + (_opts([(1, x) for x in notes]) if notes else b""))))
    body.sort(key=lambda x: x[:2])
    about = ["Cut out by pcap-path %s: the conversations with findings, and ARP, within %g s of each finding. Timestamps are the original ones; "
             "packets are in the order they passed after correcting clock skew." % (VERSION, around / SEC)]
    about += ["%s: %s. %s" % (SEV[x["sev"]], x["title"], x["detail"]) for x in finds]
    with open(path, "wb") as fh:
        fh.write(_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + _opts([(1, x) for x in about] + [(4, "pcap-path " + VERSION)])))
        for b in blocks:
            fh.write(b)
        for x in body:
            fh.write(x[2])
    return len(body), len(finds)


# ----- anonymizing
_ADDR = re.compile(r"(?<![\w:.])(?:(?P<mac>[0-9a-f]{2}(?::[0-9a-f]{2}){5})(?![\w:])|(?P<v4>\d{1,3}(?:\.\d{1,3}){3})(?![\d]|\.\d)"
                   r"|(?P<v6>(?=[0-9a-f:]*:[0-9a-f:]*:)[0-9a-f:]{2,39}(?:\.\d{1,3}\.\d{1,3}\.\d{1,3})?)(?![\w])|(?P<tail>[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2})(?![\w:]))")


class Anon:
    """Replace addresses and names consistently. Hosts of one /24 (IPv6: /64) stay in one subnet."""

    def __init__(self):
        self.ip, self.net, self.host, self.maps = {}, {}, collections.Counter(), {"mac": {}, "host": {}, "point": {}, "name": {}, "domain": {}, "label": {}}
        self.tails = {}

    def word(self, kind, s):
        if not s:
            return s
        m = self.maps[kind]
        return m.setdefault(s, "%s-%d" % ({"name": "device"}.get(kind, kind), len(m) + 1))

    def domain(self, s):
        """DNS and TLS server names, label by label, so that names under one domain still look related."""
        if not s:
            return s
        m = self.maps["label"]
        new = ".".join(x if x in ("arpa", "in-addr", "ip6") or x in ("_tcp", "_udp") else m.setdefault(x, "n%d" % (len(m) + 1)) for x in s.lower().split("."))
        self.maps["domain"][s] = new
        return new

    def app(self, a):
        if a and a[0] == "DNS":
            return a[:5] + (self.domain(a[5]),) + a[6:]
        if a and a[0] == "TLS" and any(e[0] == "ch" for e in a[1]):
            return "TLS", tuple(("ch", self.domain(e[1])) if e[0] == "ch" else e for e in a[1])
        return a

    def mac(self, s):
        m = self.maps["mac"]
        if s in m:
            return m[s]
        if s.startswith((VDR_MAC, "01:00:5e", "00:00:5e:00:01", "00:00:5e:00:02")) or s in (BCAST, "00:00:00:00:00:00") or s.startswith("33:33") and not s.startswith("33:33:ff"):
            return s
        n = len(m) + 1
        m[s] = "%s:%02x:%02x:%02x" % (s[:8], n >> 16 & 255, n >> 8 & 255, n & 255)
        self.tails[s[-8:]] = m[s][-8:]
        return m[s]

    def addr(self, s):
        if s in self.ip:
            return self.ip[s]
        try:
            a = ipaddress.ip_address(s)
        except ValueError:
            return s
        v4, new = a.version == 4, None
        if a.is_unspecified or a.is_loopback or v4 and (a.is_multicast or s == "255.255.255.255"):
            return s
        if v4:
            pub, net = a.is_global, s.rsplit(".", 1)[0]
            last = int(a) & 255
            i = self.net.setdefault((pub, net), sum(k[0] == pub for k in self.net))
            pre = "169.254.%d" % (i & 255) if a.is_link_local else "198.%d.%d" % (18 + (i >> 8), i & 255) if pub and i < 512 else "10.%d.%d" % ((i >> 8 & 127) + 128 * pub, i & 255)
            if last not in (0, 255):
                self.host[(pub, net)] += 1
                last = self.host[(pub, net)]
            new = "%s.%d" % (pre, last)
        else:
            b, k = a.packed, "ll" if a.is_link_local else "sn" if s.startswith("ff02::1:ff") else a.packed[:8]
            if a.is_multicast and k != "sn":
                return s
            if k not in ("ll", "sn"):
                i = self.net.setdefault(b[:8], sum(isinstance(x, bytes) for x in self.net))
            self.host[k] += 1
            n = self.host[k]
            new = "fe80::%x" % n if k == "ll" else "ff02::1:ff%02x:%x" % (n >> 16, n & 0xFFFF) if k == "sn" else "fd00:0:0:%x::%x" % (i, n)
        self.ip[s] = new
        return new

    def text(self, s):
        def one(m):
            k = m.lastgroup
            if m.group() in self.tails:                  # the end of a MAC address, as used in device names
                return self.tails[m.group()]
            return self.mac(m.group()) if k == "mac" else m.group() if k == "tail" else self.addr(m.group())
        return _ADDR.sub(one, s)

    def walk(self, x):
        if isinstance(x, str):
            return self.text(x)
        if isinstance(x, list):
            return [self.walk(y) for y in x]
        if isinstance(x, dict):
            return {k: self.walk(v) for k, v in x.items()}
        return x

    def before(self, points, names):
        """Host, point and device names go before the analysis, so that no text is ever built from them."""
        for p in points:
            old, p.label = p.label, self.word("point", p.label)
            if p.host:
                p.host = self.word("host", p.host)
                p.label = p.host + " " + p.label
            self.maps["point"][old] = p.label.split(" ")[-1]
            p.about, p.lone, p.file = [], [], p.label
            for o in p.obs:
                o.note = None
                o.app = self.app(o.app)
        return {k: self.word("name", v) for k, v in names.items()}

    def after(self, points):
        """Free text out of payloads: keep the HTTP method and status code only."""
        for p in points:
            for o in p.obs:
                if o.proto == "TCP" and o.pay:
                    m = re.match(rb"(HTTP/1\.\d \d{3})|([A-Z]{3,8}) \S", o.pay)
                    o.pay = b"" if not m else m.group(1) or m.group(2) + b" /..."
                for m in (o.smac, o.dmac):
                    if m:
                        self.mac(m)

    def key(self):
        rows = [(b, a) for m in [self.maps[k] for k in ("host", "point", "name", "domain", "mac")] + [self.ip] for a, b in m.items()]
        return "".join("%s\t%s\n" % x for x in rows)

UI_HTML = r'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>@@TITLE@@ - pcap-path</title>
<style>
:root{--bg:#f5f6f8;--panel:#fff;--line:#d9dde3;--text:#1b2330;--mute:#5d6878;--soft:#eef1f5;--fwd:#1d5fd1;--rev:#b45309;--bad:#c81e3a;--warn:#946200;--ok:#1b7f4d;--hi:#fff2c2;--node:#fff;--relay:#eaf0fb;--dr:#e9f5ef;--wire:#97a2b2;--tun:#7c5cc4;--sel:#e3ecfc}
@media (prefers-color-scheme:dark){:root{--bg:#12161d;--panel:#1a202a;--line:#313b4a;--text:#e5e9f0;--mute:#9ba7b8;--soft:#232b37;--fwd:#6ea3ff;--rev:#f0a24a;--bad:#ff6b81;--warn:#e2b23c;--ok:#4fc38a;--hi:#4d4218;--node:#222a36;--relay:#22304a;--dr:#1d3a30;--wire:#66738a;--tun:#a58cf0;--sel:#26375a}}
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{background:var(--bg);color:var(--text);font:13px/1.5 system-ui,"Segoe UI",sans-serif;display:grid;grid-template-columns:320px minmax(0,1fr);grid-template-rows:auto minmax(0,1fr)}
button,select,input{font:inherit;color:inherit;background:var(--panel);border:1px solid var(--line);border-radius:5px;padding:3px 9px}
button{cursor:pointer}button:hover{background:var(--soft)}
button:focus-visible,select:focus-visible,input:focus-visible,[tabindex]:focus-visible{outline:2px solid var(--fwd);outline-offset:1px}
.mono{font-family:ui-monospace,SFMono-Regular,Consolas,"DejaVu Sans Mono",monospace;font-size:12px}
header{grid-column:1/-1;display:flex;gap:16px;align-items:baseline;padding:8px 14px;background:var(--panel);border-bottom:1px solid var(--line)}
header h1{font-size:15px;margin:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
header span{color:var(--mute);white-space:nowrap}
aside{border-right:1px solid var(--line);background:var(--panel);overflow:auto;min-height:0}
aside h2{font-size:12px;margin:0;padding:9px 12px 5px;color:var(--mute);font-weight:600;position:sticky;top:0;background:var(--panel);z-index:1}
aside .q{padding:0 12px 6px}aside .q input{width:100%}
.item{display:block;width:100%;text-align:left;border:0;border-left:3px solid transparent;border-radius:0;background:none;padding:6px 12px 7px 10px;border-bottom:1px solid var(--soft)}
.item.on{background:var(--sel);border-left-color:var(--fwd)}
.item b{font-weight:600;overflow-wrap:anywhere}.item small{display:block;color:var(--mute);font-size:12px;overflow-wrap:anywhere}
.sev{display:inline-block;font-size:11px;line-height:16px;padding:0 6px;border-radius:3px;margin-right:6px;border:1px solid currentColor}
.sev.high{color:var(--bad)}.sev.mid{color:var(--warn)}.sev.low{color:var(--mute)}
main{display:grid;grid-template-rows:minmax(220px,1.15fr) auto auto minmax(170px,1fr);min-height:0;min-width:0}
#stage{position:relative;min-height:0;background:var(--panel);overflow:auto}
#stage svg{display:block}
#hud{position:sticky;left:0;top:0;padding:7px 14px 0;height:0;z-index:2;pointer-events:none}
#hud div{display:inline-block;background:var(--panel);padding:0 6px;border-radius:4px}
#bar{border-top:1px solid var(--line);border-bottom:1px solid var(--line);background:var(--panel);padding:7px 14px;display:grid;gap:5px}
#bar .row{display:flex;gap:7px;align-items:center;flex-wrap:wrap}
#bar .sp{flex:1}
#play{min-width:74px;background:var(--fwd);color:#fff;border-color:var(--fwd)}
@media (prefers-color-scheme:dark){#play{color:#0d1420}}
#tl{width:100%;height:42px;display:block;cursor:pointer;background:var(--soft);border-radius:4px}
#low{display:grid;grid-template-columns:minmax(0,.85fr) minmax(0,1.15fr);min-height:0}
.pane{min-height:0;min-width:0;display:flex;flex-direction:column;background:var(--panel)}
.pane+.pane{border-left:1px solid var(--line)}
.tools{display:flex;gap:6px;padding:5px 10px;border-bottom:1px solid var(--line);align-items:center}
.tools button.tab{border-color:transparent;color:var(--mute)}.tools button.tab.on{color:var(--text);border-color:var(--line);background:var(--soft);font-weight:600}
.tools label{display:flex;gap:4px;align-items:center;white-space:nowrap}
.tools select{min-width:0;flex:0 1 165px}.tools input[type=search]{min-width:0;flex:1 1 95px}
#list{flex:1;overflow:auto;position:relative}
.pk{position:absolute;left:0;right:0;height:23px;line-height:23px;display:grid;grid-template-columns:90px 14px minmax(0,1.6fr) minmax(110px,1fr) auto;gap:7px;padding:0 10px;white-space:nowrap;cursor:pointer;border-bottom:1px solid var(--soft)}
.pk>*{overflow:hidden;text-overflow:ellipsis}
.pk:hover{background:var(--soft)}.pk.on{background:var(--sel)}
.f{color:var(--fwd)}.r{color:var(--rev)}
.tag{font-size:11px;line-height:15px;border:1px solid currentColor;border-radius:3px;padding:0 4px;margin-left:3px;color:var(--mute)}.tag.bad{color:var(--bad)}.tag.warn{color:var(--warn)}
#side{flex:1;overflow:auto;padding:8px 12px}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:3px 7px;border-bottom:1px solid var(--soft);vertical-align:top;white-space:nowrap}
th{color:var(--mute);font-weight:600;font-size:12px}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
td.w{white-space:normal}
tr.dev td{background:var(--soft);white-space:normal;font-weight:600}
tr.dev small{font-weight:400;color:var(--text)}
tr.now td{background:var(--sel)}
.chg{background:var(--hi);border-radius:3px;padding:0 3px}
.cm{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--hi);border-radius:3px;padding:1px 6px;margin:2px 0;display:block;width:fit-content}.cm.pk0{background:none;color:var(--mute);padding:0;font-size:11.5px}
tr.cmr td{white-space:normal;padding-top:0}
.note{color:var(--mute);margin:4px 0 10px}
tr.pick{cursor:pointer}tr.pick:hover td{background:var(--soft)}tr.worse td{background:var(--hi)}
header .run button{border-radius:0;color:var(--mute)}header .run button:first-child{border-radius:5px 0 0 5px}header .run button:last-child{border-radius:0 5px 5px 0;border-left:0}header .run .on{background:var(--sel);color:var(--text);font-weight:600}
header .sp{flex:1}
dialog{background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:8px;padding:16px;width:min(480px,92vw)}dialog::backdrop{background:#0006}
dialog h3{margin:0 0 8px;font-size:14px}dialog .row{display:flex;gap:7px;justify-content:flex-end;margin-top:12px;flex-wrap:wrap}dialog input[type=text],dialog textarea{width:100%}dialog textarea{height:190px;background:var(--panel);color:inherit;border:1px solid var(--line);border-radius:5px;padding:6px}
.nd{cursor:pointer}#fl{pointer-events:none}
svg text{fill:var(--text);font-family:inherit}
.wire{fill:none;stroke:var(--wire);stroke-width:2}.wire.gap{stroke-dasharray:3 6}.wire.tun{stroke:var(--tun);stroke-width:7;opacity:.28}
.nd rect{stroke:var(--wire);stroke-width:1.3;fill:var(--node)}.nd.relay rect{fill:var(--relay)}.nd.dr rect{fill:var(--dr)}.nd.far rect,.nd.hidden rect{stroke-dasharray:4 4}
.nd.hot rect{stroke:var(--fwd);stroke-width:2.6}
.nd .t1{font-size:12.5px;font-weight:600}.nd .t2{font-size:11px;fill:var(--mute)}
.pt circle{fill:var(--panel);stroke:var(--text);stroke-width:1.4}.pt text{font-size:10.5px;font-weight:600;text-anchor:middle}
.pt.hot circle{fill:var(--fwd);stroke:var(--fwd)}.pt.hot text{fill:var(--panel)}.pt.dim{opacity:.45}
.pt.past circle{stroke:var(--fwd);stroke-width:2.4}.pt.past.rev circle{stroke:var(--rev)}
.trail{fill:none;stroke-width:4;stroke-linecap:round;stroke-linejoin:round;opacity:.6;pointer-events:none}
#legend{display:flex;flex-wrap:wrap;gap:3px 14px;align-items:center;padding:5px 14px;background:var(--panel);max-height:74px;overflow:auto;font-size:12px}
#legend b{font-weight:600;color:var(--mute)}#legend span{white-space:nowrap;border-radius:9px;padding:0 5px 0 0}#legend span.hot{background:var(--sel)}
.no{display:inline-block;min-width:17px;height:17px;line-height:15px;padding:0 3px;border:1px solid currentColor;border-radius:9px;font-size:10.5px;font-weight:600;font-style:normal;text-align:center;margin-right:4px}
.vni{font-size:11px;fill:var(--tun)}
.nat{font-size:11.5px;font-weight:600}
</style>
</head>
<body>
<header><h1 id="h1"></h1><span id="h2"></span><span class="run" id="run" hidden><button data-r="0">Problem run</button><button data-r="1">Good run</button></span><span class="sp"></span><button id="names">Names</button></header>
<aside>
  <h2 id="dh" hidden></h2><div id="diffs"></div>
  <h2 id="fh"></h2><div id="finds"></div>
  <h2 id="ch" hidden></h2><div id="comments"></div>
  <h2 id="gh"></h2><div class="q"><input type="search" id="gq" placeholder="Filter by IP, port or protocol" aria-label="Filter conversations"></div><div id="groups"></div>
</aside>
<main>
  <div id="stage"><div id="hud"><div id="hudt"></div></div><svg id="svg" xmlns="http://www.w3.org/2000/svg"></svg></div>
  <div id="legend"></div>
  <div id="bar">
    <div class="row">
      <button id="prev" title="Previous packet (←)">◀ Prev</button><button id="play" title="Play / pause (Space)">▶ Play</button><button id="next" title="Next packet (→)">Next ▶</button>
      <select id="mode" aria-label="Replay mode"><option value="step">One at a time</option><option value="real">Real timing</option></select>
      <select id="speed" aria-label="Speed"><option value="0.1">0.1×</option><option value="0.5">0.5×</option><option value="1" selected>1×</option><option value="2">2×</option><option value="5">5×</option><option value="20">20×</option></select>
      <button id="nextbad">Next problem</button>
      <span class="sp"></span><span id="clock" class="mono"></span>
    </div>
    <canvas id="tl" role="img" aria-label="Timeline. Click to jump to that time"></canvas>
  </div>
  <div id="low">
    <section class="pane"><div class="tools"><select id="conv" aria-label="Connection"></select><label><input type="checkbox" id="bad">Problems</label><input type="search" id="pq" placeholder="Filter" aria-label="Filter packets"><span id="cnt" class="note" style="margin:0;white-space:nowrap"></span></div><div id="list" tabindex="0"></div></section>
    <section class="pane"><div class="tools"><button class="tab on" data-t="hops">Path taken</button><button class="tab" data-t="segs">Segment times</button><button class="tab" data-t="tcp">TCP</button><button class="tab" data-t="cmp" hidden>Comparison</button><button class="tab" data-t="pts">Capture points</button></div><div id="side"></div></section>
  </div>
</main>
<dialog id="dlg"><div id="dlgb"></div></dialog>
<script type="application/json" id="data">@@DATA@@</script>
<script>
"use strict";
const dataEl=document.getElementById("data"),ALL=JSON.parse(dataEl.textContent);
dataEl.textContent="";const SHELL="<!DOCTYPE html>\n"+document.documentElement.outerHTML;   // the page without its data, for saving a copy
let D=ALL;
const $=i=>document.getElementById(i),S=i=>i<0?"":D.strs[i];
const esc=s=>String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const SEV={high:"High",mid:"Warning",low:"Info"};
const TAG={lost:["lost","bad"],noans:["no reply","bad"],err:["error","bad"],rst:["RST","warn"],retx:["retx","warn"],tlserr:["TLS failed","bad"],dnserr:["DNS error","bad"],down:["down","bad"],seg:["segment","" ],dup:["",""]};
const BAD=["lost","noans","err","tlserr","dnserr","down"];
// Field indexes of a packet
const J={conv:0,dir:1,t:2,back:3,flags:4,lost:5,sum:6,path:7,obs:8,info:9,exp:10};
const O={pt:0,no:1,dt:2,smac:3,dmac:4,vlan:5,tun:6,vni:7,osrc:8,odst:9,src:10,sport:11,dst:12,dport:13,ttl:14,ipid:15,len:16,rep:17,note:18};
let G=null,gi=-1,view=[],cur=-1,tab="hops",playing=false,flights=[],vt=0,last=0,range=null;

function wall(us,frac=3){const d=new Date(D.base+us/1000+D.tz*60000);return d.toISOString().slice(11,19)+"."+String(Math.floor(((D.base*1000+us)%1e6+1e6)%1e6)).padStart(6,"0").slice(0,frac)}
function dur(us){const a=Math.abs(us);return a<1000?us.toFixed(0)+" µs":a<1e6?(us/1000).toFixed(a<1e4?3:1)+" ms":(us/1e6).toFixed(2)+" s"}
const cnt=(n,w)=>n+" "+w+(n===1?"":"s"),WAY=["forward","return"],Way=["Forward","Return"];
const addr=(ip,p)=>S(ip)+(p>=0&&G.proto!=="ARP"&&G.proto!=="ICMP"?":"+p:"");
const isBad=j=>BAD.some(b=>j[J.flags].includes(b));

/* ---------- left column ---------- */
function drawFinds(){
  $("fh").textContent=`Findings (${D.finds.length})`;
  $("finds").innerHTML=D.finds.map((f,i)=>`<button class="item" data-f="${i}"><span class="sev ${f.sev}">${SEV[f.sev]}</span><b>${esc(f.title)}</b><small>${esc(f.detail)}</small>${f.g>=0?`<small>${esc(D.groups[f.g].proto+" "+D.groups[f.g].title)}${f.t!=null?" / "+wall(f.t):""}</small>`:""}</button>`).join("")||`<p class="note" style="padding:0 12px">No problems found in what was captured.</p>`;
}
function drawGroups(){
  const q=$("gq").value.trim().toLowerCase();let n=0;
  $("groups").innerHTML=D.groups.map((g,i)=>{
    if(q&&!(g.proto+" "+g.title+" "+g.nat.flat().join(" ")+" "+g.convs.slice(0,200).map(c=>c[0]).join(" ")).toLowerCase().includes(q))return"";
    n++;return`<button class="item${i===gi?" on":""}" data-g="${i}"><b>${esc(g.proto)}</b> ${esc(g.title)}<small>${cnt(g.n,"packet")}${g.convs.length>1?` / ${g.convs.length} connections`:""}</small></button>`}).join("");
  $("gh").textContent=`Conversations (${n===D.groups.length?n:n+" of "+D.groups.length})`;
}

const autoNote=s=>s.startsWith("CAPPT ");        // metadata line pktcap-uw writes on every packet
const notes=j=>j[J.obs].flatMap(o=>o[O.note].map(S));
function drawComments(){
  if(!D.comments.length)return;$("ch").hidden=false;$("ch").textContent=`Packet comments (${D.comments.length})`;
  $("comments").innerHTML=D.comments.map((c,i)=>`<button class="item" data-c="${i}"><b>${esc(c[4])}</b><small>${esc(D.points[c[2]].label)} / frame ${c[3]}${c[0]<0?" (not decoded, so not on the diagram)":""}</small></button>`).join("")
}

/* ---------- comparison with a good run ---------- */
const C=ALL.cmp;
function drawDiffs(){
  if(!C)return;$("dh").hidden=false;$("dh").textContent=`Differences from the good run (${C.diffs.length})`;
  $("diffs").innerHTML=C.diffs.map((f,i)=>`<button class="item" data-x="${i}"><span class="sev ${f.sev}">${SEV[f.sev]}</span><b>${esc(f.title)}</b><small>${esc(f.detail)}</small></button>`).join("")||`<p class="note" style="padding:0 12px">Nothing notable differs.</p>`
}
function useRun(good){D=good?ALL.good:ALL;cur=-1;view=[];document.querySelectorAll("#run button").forEach(b=>b.classList.toggle("on",(b.dataset.r==="1")===!!good));
  $("comments").innerHTML="";$("ch").hidden=true;$("h2").textContent=headline();drawFinds();drawComments()}
const pairNow=()=>C&&C.pairs.find(p=>p[D===ALL?1:0]===gi);
function cmpTab(){
  const p=pairNow(),nt=C.notes.map(n=>`<p class="note">${esc(n)}</p>`).join("");
  if(!p)return`<p class="note">This conversation exists only in the ${D===ALL?"problem":"good"} run.</p>`+nt;
  return`<table><tr><th></th><th>Good run</th><th>Problem run</th></tr>`+p[2].map(r=>`<tr${r[3]===2?' class="worse"':""}><td class="w">${esc(r[0])}</td><td class="w">${esc(r[1])}</td><td class="w">${esc(r[2])}${r[3]===1?" (better)":""}</td></tr>`).join("")+`</table><p class="note">Highlighted rows got worse or changed. Small differences are not highlighted. Switch runs at the top to see each path.</p>`+nt
}

/* ---------- names ---------- */
const keyOf=d=>d.kind==="dr"?[]:[...d.ips,...d.macs];
const sets=()=>ALL.good?[ALL,ALL.good]:[ALL];
function put(d,name){if(d.was===undefined)d.was=d.name;d.name=name||d.was;d.own=!!name}
const holders=(s,ip)=>s.devs.filter(d=>d.ips.includes(ip)&&d.kind!=="dr");
function setName(k,name){for(const s of sets())for(const d of s.devs)if(keyOf(d).includes(k))put(d,name)}
function setOne(d,name){                // the same device in both runs: by MAC, or by an address nothing else holds (a shared VIP does not count)
  const macs=d.macs,ips=d.ips.filter(ip=>sets().every(s=>holders(s,ip).length<2));put(d,name);
  for(const s of sets())for(const e of s.devs)if(e!==d&&e.kind!=="dr"&&(e.macs.some(m=>macs.includes(m))||e.ips.some(ip=>ips.includes(ip))))put(e,name)}
const nameFile=()=>[...new Set(sets().flatMap(s=>s.devs.filter(d=>d.own&&keyOf(d).length).flatMap(d=>{
  const ips=d.ips.filter(ip=>sets().every(q=>holders(q,ip).every(e=>e.name===d.name)));return(d.macs.length&&!ips.length?d.macs:ips.length?ips:d.ips).map(k=>k+" "+d.name)})))].join("\n");
function save(name,text,type){const a=document.createElement("a");const u=URL.createObjectURL(new Blob([text],{type}));a.setAttribute("href",u);a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(u),5000)}
function redraw(){drawGraph();go(cur,false);drawSide()}
/* No <form>: the upload page serves reports in a sandbox, where the browser blocks every form, method="dialog" included */
function ask(html,ok){const d=$("dlg"),end=yes=>{d.close();if(yes)ok()};$("dlgb").innerHTML=html;
  d.onclick=e=>{const b=e.target.closest("button[value]");if(b)end(b.value==="ok")};
  d.onkeydown=e=>{if(e.key==="Enter"&&!e.isComposing&&e.target.matches("input[type=text]")){e.preventDefault();end(true)}};d.showModal()}
function rename(i){const d=D.devs[i],k=keyOf(d);if(!k.length)return;
  ask(`<h3>Name this device</h3><p class="note mono">${esc(k.join(", "))}</p><input type="text" id="nm" maxlength="60" aria-label="Name"><div class="row"><button type="button" value="cancel">Cancel</button><button type="button" value="ok">Rename</button></div>`,()=>{setOne(d,$("nm").value.trim());redraw()});
  $("nm").value=d.own?d.name:"";$("nm").placeholder=d.name;$("nm").focus()}
$("names").onclick=()=>{
  ask(`<h3>Device names</h3><p class="note">One per line: IP or MAC address, then the name. You can also click a device in the diagram. The same text works as a file for <span class="mono">--names</span> and on the upload page.</p><textarea id="nt" class="mono" aria-label="Names"></textarea><p class="note" id="nmsg">Names are lost when the page is closed unless you save them.</p>
  <div class="row"><button type="button" id="nload">Load file</button><button type="button" id="ntxt">Save names</button><button type="button" id="nhtml">Save page with names</button><button type="button" value="cancel">Cancel</button><button type="button" value="ok">Apply</button></div><input type="file" id="nf" accept=".txt,text/plain" hidden>`,()=>{applyNames();redraw()});
  $("nt").value=nameFile();
  $("nload").onclick=()=>$("nf").click();$("nf").onchange=async e=>{const f=e.target.files[0];if(f)$("nt").value=($("nt").value.trim()+"\n"+await f.text()).trim()};
  $("ntxt").onclick=()=>{save("names.txt",$("nt").value.trim()+"\n","text/plain")};
  $("nhtml").onclick=()=>{applyNames();redraw();const mk='id="data">',at=SHELL.indexOf(mk)+mk.length,j=JSON.stringify(ALL).replace(/</g,"\\u003c");save((D.title.replace(/[^\w.-]+/g,"_").slice(0,60)||"pcap-path")+".html",SHELL.slice(0,at)+j+SHELL.slice(at),"text/html")}
};
function applyNames(){
  for(const s of sets())for(const d of s.devs)if(d.own){d.name=d.was===undefined?d.name:d.was;d.own=false}
  const by=new Map();for(const l of $("nt").value.split("\n")){const m=l.replace(/#.*/,"").trim().match(/^(\S+)[\s=]+(.+)$/);if(m)by.set(m[1].toLowerCase(),m[2].trim())}
  const mac=k=>/^(..:){5}..$/.test(k);for(const w of[false,true])for(const[k,n]of by)if(mac(k)===w)setName(k,n)      // a MAC is more specific than an address
}

/* ---------- path diagram ---------- */
let geo={};
function layout(g){
  const W=Math.max(640,$("stage").offsetWidth),NW=136,NH=44,col={},ns=g.graph.nodes;
  for(const n of ns)col[n[0]]=n[1];
  const cols=Math.max(0,...ns.map(n=>n[1]))+1,rows=Math.max(0,...ns.map(n=>n[2]))+1,gap=Array(Math.max(0,cols-1)).fill(64);
  let span=0;
  for(const l of g.graph.links){const a=Math.min(col[l[0]],col[l[1]]),d=Math.abs(col[l[0]]-col[l[1]]);if(d===1)gap[a]=Math.max(gap[a],l[2].length*27+26);span=Math.max(span,d)}
  // Links that skip columns bend downwards, or upwards when devices sit below
  const up=g.graph.links.some(l=>ns.some(n=>n[1]>Math.min(col[l[0]],col[l[1]])&&n[1]<Math.max(col[l[0]],col[l[1]])&&n[2]>0));
  const used=gap.reduce((a,b)=>a+b,0)+cols*NW,extra=cols>1?Math.max(0,Math.min(120,(W-60-used)/(cols-1))):0,xs=[NW/2];
  for(const w of gap)xs.push(xs[xs.length-1]+NW+w+extra);
  const wide=xs[xs.length-1]+NW/2,x0=Math.max(24,(W-wide)/2),dy=124,foot=(span>1&&!up?60+span*26:40)+10;
  let top=84+(up?30+span*24:0);const need=top+(rows-1)*dy+NH/2+foot,H=Math.max(need,$("stage").offsetHeight);top+=Math.min(90,(H-need)/2);
  const pos={};for(const[n,c,q]of ns)pos[n]={x:x0+xs[c],y:top+q*dy,c,r:q};
  return{W:Math.max(W,wide+48),H,NW,NH,pos,up}
}
function curve(a,b,up){           // quadratic Bezier between two devices; bends around skipped columns
  const d=Math.abs(a.c-b.c);let cx=(a.x+b.x)/2,cy=(a.y+b.y)/2;
  if(d>1)cy=up?Math.min(a.y,b.y)-2*(30+d*22):Math.max(a.y,b.y)+2*(44+d*24);
  else if(d===0)cx+=64;
  return{a,b,cx,cy,q:f=>{const u=1-f;return{x:u*u*a.x+2*u*f*cx+f*f*b.x,y:u*u*a.y+2*u*f*cy+f*f*b.y}}}
}
function edgeOut(c,f0,f1,NW,NH){      // find where the curve leaves the box
  const n=f0<f1?f0:f0,s=f0<f1?.01:-.01;let f=n;
  const o=c.q(n);for(let i=0;i<100;i++){const p=c.q(f);if(Math.abs(p.x-o.x)>NW/2||Math.abs(p.y-o.y)>NH/2)return f;f+=s}return n
}
function short(s,n){return s.length>n?s.slice(0,n-1)+"…":s}
function drawGraph(){
  const g=G;
  const used=[...new Set(g.graph.links.flatMap(l=>l[2].map(p=>p[0])))].sort((a,b)=>a-b);
  $("legend").innerHTML=used.length?`<b>Capture points</b>`+used.map(p=>`<span data-pt="${p}" title="${esc(D.points[p].file)}"><i class="no">${+p+1}</i>${esc(D.points[p].label)}</span>`).join(""):"";
  const L=layout(g),svg=$("svg"),out=[];geo={L,links:{},ld:{}};
  for(const l of g.graph.links){
    const[a,b,pts,n,tun,gap]=l,c=curve(L.pos[a],L.pos[b],L.up),f0=edgeOut(c,0,1,L.NW,L.NH),f1=edgeOut(c,1,0,L.NW,L.NH);
    const sorted=pts.slice().sort((p,q)=>p[1]-q[1]),fr={};
    sorted.forEach((p,i)=>fr[p[0]]=f0+(f1-f0)*(i+1)/(sorted.length+1));
    geo.links[a+"_"+b]={c,f0,f1,fr};
    const d=`M${c.a.x} ${c.a.y}Q${c.cx} ${c.cy} ${c.b.x} ${c.b.y}`;
    if(tun.length)out.push(`<path class="wire tun" d="${d}"/>`);
    out.push(`<path class="wire${gap&&!pts.length?" gap":""}" d="${d}"><title>Forward ${n[0]} / return ${n[1]} packets${gap&&!pts.length?". This stretch was not captured":""}</title></path>`);
    if(tun.length){const m=c.q((f0+f1)/2);out.push(`<text class="vni" x="${m.x}" y="${m.y-17}" text-anchor="middle">${esc(tun.map(t=>t[0]+(t[1]!=null?" "+t[1]:"")).join(" / "))}</text>`)}
  }
  out.push(`<path id="trail" class="trail"/>`);        // above the lines, below the numbers and boxes
  for(const l of g.graph.links){const e=geo.links[l[0]+"_"+l[1]];
    for(const p in e.fr){const q=e.c.q(e.fr[p]),P=D.points[p];out.push(`<g class="pt" data-pt="${p}" data-l="${l[0]}_${l[1]}" transform="translate(${q.x} ${q.y})"><circle r="9.5"/><text y="3.8">${+p+1}</text><title>${esc(P.label)} (${esc(P.file)})</title></g>`)}}
  for(const[n]of g.graph.nodes){const d=D.devs[n],p=L.pos[n],nm=d.kind==="dr"?"NSX DR":d.name,cls=d.kind==="mac"?(d.relay?"relay":"host"):d.kind;
    const sub=d.kind==="far"?(d.ips[0]===d.name?"beyond capture":d.ips[0]||""):d.kind==="dr"?d.host:d.ips.filter(x=>x!==d.name)[0]||(d.macs[0]||"");
    out.push(`<g class="nd ${cls}" data-n="${n}" transform="translate(${p.x-L.NW/2} ${p.y-L.NH/2})"><rect width="${L.NW}" height="${L.NH}" rx="7"/><text class="t1" x="${L.NW/2}" y="${sub?19:27}" text-anchor="middle">${esc(short(nm,nm.match(/[^ -~]/)?12:18))}</text>${sub?`<text class="t2 mono" x="${L.NW/2}" y="35" text-anchor="middle">${esc(short(sub,20))}</text>`:""}<title>${esc([d.name,...d.ips,...d.macs,...(d.kind==="dr"?[]:["Click to rename"])].join("\n"))}</title></g>`)}
  out.push(`<g id="notes"></g><g id="fl"></g>`);svg.innerHTML=out.join("");
  const st=$("stage"),sw=st.offsetWidth,k=L.k=Math.max(.66,Math.min(1,sw/L.W));   // shrink to fit, then scroll sideways
  svg.setAttribute("viewBox",`0 0 ${L.W} ${L.H}`);svg.setAttribute("width",L.W*k);svg.setAttribute("height",L.H*k);
  st.style.overflowX=L.W*k>sw+1?"auto":"hidden";st.style.overflowY=L.H*k>st.offsetHeight+1?"auto":"hidden"   // no scroll bars unless needed
}

/* ---------- packet motion ---------- */
function track(j){                    // list of waypoints [{x,y,link,f,obs,node}]
  const path=D.paths[j[J.path]],w=[];let prev=null,pend=[];
  for(const x of path){
    if(x===null)continue;
    if(x<0){pend.push(-x-1);continue}
    if(prev===null||prev===x){ if(prev===null&&pend.length===0)w.push({node:x,...geo.L.pos[x]});pend=[];prev=x;continue}
    const k=prev<x?prev+"_"+x:x+"_"+prev,e=geo.links[k];
    if(e){for(const o of pend){const f=e.fr[j[J.obs][o][O.pt]];if(f!==undefined)w.push({link:k,f,obs:o,...e.c.q(f)})}
      w.push({link:k,f:prev<x?1:0,node:x,...geo.L.pos[x]})}
    pend=[];prev=x}
  // a lost packet stops partway along the next link
  if(j[J.lost]>=0){let i=w.length-1;while(i>0&&w[i].obs===undefined)i--;const a=w[i],b=w[i+1];w.length=i+1;
    if(b){const e=geo.links[b.link],f=a.link===b.link?a.f+(b.f-a.f)*.45:b.f;w.push({link:b.link,f,...e.c.q(f),dead:true})}else w[i].dead=true}
  return w
}
function between(a,b,u){              // from a to b along the link
  if(b.link){const e=geo.links[b.link];let fa;if(a.link===b.link&&a.node===undefined)fa=a.f;else{const[s]=b.link.split("_");fa=a.node===+s?0:1}
    return e.c.q(fa+(b.f-fa)*u)}
  return{x:a.x+(b.x-a.x)*u,y:a.y+(b.y-a.y)*u}
}
function launch(idx,quick){
  const j=D.js[idx],w=track(j);if(!w.length)return null;
  const f={idx,j,w,i:0,u:0,quick,obs:0,done:false,el:null};
  const arp=S(j[J.obs][0][O.src])&&D.groups[gi].proto==="ARP";
  const el=document.createElementNS("http://www.w3.org/2000/svg","g");const c=`var(--${j[J.dir]?"rev":"fwd"})`;
  el.innerHTML=`<circle class="ring" r="12" fill="none" stroke="var(--tun)" stroke-width="3" opacity="0"/><circle r="${quick?5:7}" fill="${c}"/>`+(quick?"":`<g class="lb" transform="translate(0 -30)"><rect rx="4" height="19" y="-13" fill="var(--panel)" stroke="${c}"/><text class="mono" y="1" text-anchor="middle" style="font-size:11.5px"></text></g>`);
  if(!quick){f.trail=[[w[0].x,w[0].y]];$("trail").style.stroke=c}
  $("fl").appendChild(el);f.el=el;f.arp=arp;label(f);place(f);return f
}
function label(f){
  const o=f.j[J.obs][f.obs];f.el.querySelector(".ring").setAttribute("opacity",S(o[O.tun])?1:0);
  if(f.quick)return;
  const t=`${addr(o[O.src],o[O.sport],f.arp)} → ${addr(o[O.dst],o[O.dport],f.arp)}`,x=f.el.querySelector("text"),r=f.el.querySelector("rect");x.textContent=t;
  const w=t.length*7.1+14;r.setAttribute("width",w);r.setAttribute("x",-w/2);f.lw=w
}
function place(f){const a=f.w[f.i],b=f.w[f.i+1],p=b?between(a,b,f.u):a;f.el.setAttribute("transform",`translate(${p.x} ${p.y})`);
  if(f.trail)$("trail").setAttribute("d","M"+f.trail.map(q=>q.join(" ")).join("L")+(b?bits(a,b,f.u):""));
  if(!f.quick){const m=(f.lw||0)/2+6,W=geo.L.W,dx=Math.max(m-p.x,Math.min(0,W-m-p.x));f.el.querySelector(".lb").setAttribute("transform",`translate(${dx} -30)`);
    const s=$("stage"),x=p.x*geo.L.k;if(s.scrollWidth>s.clientWidth+4&&(x<s.scrollLeft+90||x>s.scrollLeft+s.clientWidth-90))s.scrollLeft=x-s.clientWidth/2}}
function bits(a,b,u){const n=Math.max(1,Math.ceil(16*u));let d="";for(let i=1;i<=n;i++){const q=between(a,b,u*i/n);d+=`L${q.x} ${q.y}`}return d}
function arrive(f){                   // reached a waypoint
  const p=f.w[f.i];
  if(f.trail&&f.i)for(let i=1;i<=16;i++){const q=between(f.w[f.i-1],p,i/16);f.trail.push([q.x,q.y])}
  if(p.obs!==undefined){const a=f.j[J.obs][f.obs];f.obs=p.obs;label(f);if(!f.quick){hot(".pt",e=>e.dataset.pt==f.j[J.obs][p.obs][O.pt]&&e.dataset.l===p.link,f.j[J.dir]);mark(p.obs);where(f,p.obs);natNote(f,a,f.j[J.obs][p.obs])}}
  if(p.node!==undefined&&!f.quick){hot(".nd",e=>+e.dataset.n===p.node);$("where").textContent=" / "+(D.devs[p.node].kind==="dr"?"NSX DR ("+D.devs[p.node].host+")":D.devs[p.node].name)}
  if(p.dead){const x=document.createElementNS("http://www.w3.org/2000/svg","text");x.textContent="✕ not seen beyond here";x.setAttribute("text-anchor","middle");x.setAttribute("y",f.quick?4:42);x.setAttribute("style","fill:var(--bad);font-weight:700;font-size:12.5px");f.el.appendChild(x)}
}
function natNote(f,a,b){
  if(a===b)return;const path=D.paths[f.j[J.path]];let at=null,pr=null;for(const x of path){if(x===null)continue;if(x>=0)pr=x;else if(-x-1===f.obs){at=pr;break}}
  const c=[];if(a[O.src]!==b[O.src])c.push(`source ${S(a[O.src])} → ${S(b[O.src])}`);if(a[O.dst]!==b[O.dst])c.push(`destination ${S(a[O.dst])} → ${S(b[O.dst])}`);
  if(!c.length||at===null||f.arp)return;const p=geo.L.pos[at];
  const k=$("notes").querySelectorAll(`[data-at="${at}"]`).length;
  $("notes").insertAdjacentHTML("beforeend",c.map((t,i)=>`<text class="nat" data-at="${at}" x="${p.x}" y="${p.y+38+(k+i)*15}" text-anchor="middle" style="fill:var(--${f.j[J.dir]?"rev":"fwd"})">${esc(t)}</text>`).join(""))
}
function where(f,i){                 // which capture point the packet is at, and the measured time since the first one
  const o=f.j[J.obs][i];$("where").innerHTML=` / <i class="no">${o[O.pt]+1}</i>${esc(D.points[o[O.pt]].label)} &nbsp;+${dur(o[O.dt])}`;
  document.querySelectorAll("#legend [data-pt]").forEach(e=>e.classList.toggle("hot",+e.dataset.pt===o[O.pt]))
}
function hot(sel,fn,rev){document.querySelectorAll("#svg "+sel).forEach(e=>{const h=!!fn&&!!fn(e);e.classList.toggle("hot",h);if(!fn)e.classList.remove("past","rev");else if(h&&sel===".pt"){e.classList.add("past");e.classList.toggle("rev",!!rev)}})}
function clearFlights(){flights=[];if($("fl"))$("fl").innerHTML="";if($("notes"))$("notes").innerHTML="";if($("trail"))$("trail").removeAttribute("d");document.querySelectorAll("#legend .hot").forEach(e=>e.classList.remove("hot"));hot(".pt");hot(".nd")}
function advance(f,ms){               // move forward by ms
  let left=ms;                        // hops keep one speed whatever their length
  while(left>0&&!f.done){if(f.i>=f.w.length-1){f.done=true;break}
    if(f.hold>0){const h=Math.min(left,f.hold);f.hold-=h;left-=h;continue}
    const a=f.w[f.i],b=f.w[f.i+1],per=f.quick?Math.max(60,900/f.w.length):Math.max(160,Math.hypot(b.x-a.x,b.y-a.y)*3.2),need=(1-f.u)*per;
    if(left<need){f.u+=left/per;left=0}else{left-=need;f.u=0;f.i++;arrive(f);f.hold=f.quick?0:f.w[f.i].obs!==undefined?160:90}}
  place(f)
}
function finish(f){while(f.i<f.w.length-1){f.i++;f.u=0;arrive(f)}place(f);f.done=true}

/* ---------- selection and replay ---------- */
function selectGroup(i,keep){
  if(i<0||!D.groups[i])return;
  gi=i;G=D.groups[i];playing=false;flights=[];drawGraph();drawGroups();
  const has=new Set();for(let k=G.from;k<G.to;k++)has.add(D.js[k][J.conv]);
  $("conv").innerHTML=`<option value="">All connections (${G.convs.length})</option>`+G.convs.map((c,k)=>has.has(k)?`<option value="${k}">${esc((c[1]?"back side ":"")+c[0])}</option>`:"").join("");
  $("bad").checked=false;$("pq").value="";range=null;refilter();if(!keep)go(typical(),false);paintPlay();drawTl();if(tab!=="hops")drawSide()
}
function typical(){                   // first packet on the most common path, not one caught midway at capture start
  const n={};let best=0;for(const k of view){const p=D.js[k][J.path];n[p]=(n[p]||0)+1;if(D.js[k][J.dir]===0&&n[p]>(n[best]||0))best=p}
  return Math.max(0,view.findIndex(k=>D.js[k][J.path]===best))
}
function refilter(){
  const c=$("conv").value,b=$("bad").checked,q=$("pq").value.trim().toLowerCase(),now=cur>=0?view[cur]:null;view=[];
  for(let k=G.from;k<G.to;k++){const j=D.js[k];if(c!==""&&j[J.conv]!=c)continue;if(b&&!j[J.flags].replace(/dup|seg/g,"").trim())continue;
    if(q&&!(S(j[J.sum])+" "+S(j[J.info])+" "+notes(j).join(" ")+" "+j[J.obs].map(o=>S(o[O.src])+":"+o[O.sport]+" "+S(o[O.dst])+":"+o[O.dport]).join(" ")).toLowerCase().includes(q))continue;view.push(k)}
  cur=now===null?-1:view.indexOf(now);$("cnt").textContent=cnt(view.length,"packet")+(G.to-G.from<G.n?` (sampled from ${G.n})`:"");drawList()
}
function go(i,animate=true){
  if(!view.length){cur=-1;clearFlights();drawSide();$("hudt").textContent="No matching packets";return}
  cur=Math.max(0,Math.min(view.length-1,i));clearFlights();hud();if(tab==="hops")drawSide();const f=launch(view[cur]);if(f){flights=[f];arrive(f);if(!animate)finish(f)}
  vt=D.js[view[cur]][J.t];scrollTo(cur);drawList();drawTl();if(!playing&&animate)kick()
}
function hud(){const j=D.js[view[cur]];if(!j)return;$("hudt").innerHTML=`<b class="${j[J.dir]?"r":"f"}">${Way[j[J.dir]]}</b> ${esc(S(j[J.sum]))} ${tags(j)}<span id="where"></span>`}
function tags(j){const n=notes(j).filter(x=>!autoNote(x));return(n.length?`<span class="tag" title="${esc(n.join("\n"))}">comment</span>`:"")+j[J.flags].split(" ").filter(t=>t&&t!=="dup").map(t=>`<span class="tag ${TAG[t][1]}">${TAG[t][0]}</span>`).join("")}
function paintPlay(){$("play").textContent=playing?"❚❚ Pause":"▶ Play"}
function toggle(){playing=!playing;if(playing){if(cur>=view.length-1)go(0);if($("mode").value==="real"){clearFlights();vt=D.js[view[Math.max(cur,0)]][J.t];rp=Math.max(cur,0)}}paintPlay();kick()}
let rp=0,raf=0;
function kick(){if(!raf){last=performance.now();raf=requestAnimationFrame(tick)}}
function tick(now){
  raf=0;const ms=Math.min(100,now-last),sp=+$("speed").value;last=now;
  if(playing&&$("mode").value==="real"){
    vt+=ms*1000*sp;let moved=false;
    while(rp<view.length&&D.js[view[rp]][J.t]<=vt){if(flights.length<60){const f=launch(view[rp],true);if(f){arrive(f);flights.push(f)}}cur=rp;rp++;moved=true}
    for(const f of flights)advance(f,ms);
    flights=flights.filter(f=>{if(f.done){f.age=(f.age||0)+ms;if(f.age>(f.w[f.w.length-1].dead?1600:60)){f.el.remove();return false}}return true});
    if(moved){scrollTo(cur);drawList();hud();if(tab==="hops")drawSide()}drawTl();
    if(rp>=view.length&&!flights.length){playing=false;paintPlay()}
  }else{
    for(const f of flights)advance(f,ms*sp);
    if(playing&&(!flights.length||flights[0].done)){pause+=ms*sp;if(pause>(flights[0]&&flights[0].w[flights[0].w.length-1].dead?1300:380)){pause=0;if(cur<view.length-1)go(cur+1);else{playing=false;paintPlay()}}}
  }
  if(playing||flights.some(f=>!f.done)){raf=requestAnimationFrame(tick)}
}
let pause=0;
function seek(us){let a=0,b=view.length;while(a<b){const m=(a+b)>>1;D.js[view[m]][J.t]<us?a=m+1:b=m}rp=a;if(playing&&$("mode").value==="real"){vt=us;cur=Math.min(a,view.length-1)}else go(a)}

/* ---------- timeline ---------- */
function drawTl(){
  const c=$("tl"),r=devicePixelRatio||1,W=c.clientWidth,H=c.clientHeight;if(!W)return;c.width=W*r;c.height=H*r;const x=c.getContext("2d");x.scale(r,r);
  const css=getComputedStyle(document.documentElement),col=n=>css.getPropertyValue(n).trim(),h=G.hist,m=Math.max(1,...h.map(b=>Math.max(b[0],b[1]))),w=W/h.length,mid=H/2;
  if(range){x.fillStyle=col("--hi");x.fillRect(range[0]/D.span*W-2,0,Math.max(4,(range[1]-range[0])/D.span*W+4),H)}
  h.forEach((b,i)=>{const s=v=>v?Math.max(2,Math.sqrt(v/m)*(mid-4)):0;x.fillStyle=col("--fwd");x.fillRect(i*w,mid-s(b[0]),Math.max(1,w-.6),s(b[0]));x.fillStyle=col("--rev");x.fillRect(i*w,mid,Math.max(1,w-.6),s(b[1]));if(b[2]){x.fillStyle=col("--bad");x.fillRect(i*w,0,Math.max(2,w),3)}});
  const t=playing&&$("mode").value==="real"?vt:cur>=0?D.js[view[cur]][J.t]:0;x.fillStyle=col("--text");x.fillRect(t/D.span*W-.75,0,1.5,H);
  $("clock").textContent=`${wall(t,6)}  (+${(t/1e6).toFixed(3)} s)`
}

/* ---------- packet list ---------- */
const RH=23;
function drawList(){
  const el=$("list"),top=Math.floor(el.scrollTop/RH),n=Math.ceil(el.clientHeight/RH)+2,out=[`<div style="height:${view.length*RH}px"></div>`];
  for(let i=Math.max(0,top-1);i<Math.min(view.length,top+n);i++){const j=D.js[view[i]],o=j[J.obs][0],arp=G.proto==="ARP";
    out.push(`<div class="pk${i===cur?" on":""}" data-i="${i}" style="top:${i*RH}px"><span class="mono">${wall(j[J.t],3)}</span><span class="${j[J.dir]?"r":"f"}" title="${Way[j[J.dir]]}">${j[J.dir]?"←":"→"}</span><span class="mono">${esc(addr(o[O.src],o[O.sport],arp)+" → "+addr(o[O.dst],o[O.dport],arp))}</span><span title="${esc(S(j[J.info])||S(j[J.sum]))}">${esc(S(j[J.sum]))}</span><span>${tags(j)}</span></div>`)}
  el.innerHTML=out.join("")
}
function scrollTo(i){const el=$("list"),y=i*RH;if(y<el.scrollTop||y>el.scrollTop+el.clientHeight-RH*2)el.scrollTop=Math.max(0,y-el.clientHeight/2)}

/* ---------- detail tabs ---------- */
function drawSide(){const el=$("side");if(tab==="segs")el.innerHTML=segs();else if(tab==="tcp")el.innerHTML=tcpTab();else if(tab==="cmp")el.innerHTML=cmpTab();else if(tab==="pts")el.innerHTML=pts();else el.innerHTML=cur>=0&&view.length?hops(D.js[view[cur]]):""}
let meta=false;
function mark(o){const s=$("side");document.querySelectorAll("#side tr[data-o]").forEach(e=>{const on=+e.dataset.o===o;e.classList.toggle("now",on);
  if(on){const a=e.getBoundingClientRect(),b=s.getBoundingClientRect();if(a.bottom>b.bottom-4)s.scrollTop+=a.bottom-b.bottom+40;else if(a.top<b.top)s.scrollTop-=b.top-a.top+40}})}
function hops(j){
  const obs=j[J.obs],out=[];let prev=null,dev=[];const arp=G.proto==="ARP";
  out.push(`<div class="note mono" style="white-space:normal">${esc(S(j[J.info])||S(j[J.sum]))}${S(j[J.exp])?`<br>tshark notes: ${esc(S(j[J.exp]))}`:""}</div>`);
  if(j[J.lost]>=0)out.push(`<div class="note" style="color:var(--bad)">Other packets of this traffic are also seen further on at ${esc(D.points[j[J.lost]].label)}; this one is not.</div>`);
  out.push(`<table><tr><th>Capture point</th><th class="n">Elapsed</th><th>Source → destination</th><th>MAC</th><th class="n">TTL</th><th>Carried as</th><th class="n">Frame</th></tr>`);
  const c=(v,ch)=>ch?`<span class="chg">${esc(v)}</span>`:esc(v),tail=m=>S(m).slice(-8);
  for(const x of D.paths[j[J.path]]){
    if(x===null){dev.push(null);continue}
    if(x>=0){dev.push(x);continue}
    const i=-x-1,o=obs[i],ch=[];
    if(prev){if(prev[O.src]!==o[O.src])ch.push(`source IP ${S(prev[O.src])} → ${S(o[O.src])}`);if(prev[O.dst]!==o[O.dst])ch.push(`destination IP ${S(prev[O.dst])} → ${S(o[O.dst])}`);
      if(prev[O.sport]!==o[O.sport])ch.push(`${G.proto==="ICMP"?"id":"source port"} ${prev[O.sport]} → ${o[O.sport]}`);if(G.proto!=="ICMP"&&prev[O.dport]!==o[O.dport])ch.push(`destination port ${prev[O.dport]} → ${o[O.dport]}`);
      if(prev[O.ttl]!==o[O.ttl])ch.push(`TTL ${prev[O.ttl]} → ${o[O.ttl]}`)}
    if(dev.length){out.push(`<tr class="dev"><td colspan="7">${dev.map(d=>d===null?"┄":esc(D.devs[d].name)).join(" ")}${ch.length?` <small>${esc(ch.join(", "))}</small>`:""}</td></tr>`);dev=[]}
    const p=prev||o,T=S(o[O.tun]),via=T?(S(o[O.osrc])?`${T}${o[O.vni]<0?"":" "+o[O.vni]} (${S(o[O.osrc])} → ${S(o[O.odst])})`:`${T} label ${o[O.vni]}`):o[O.vlan]>=0?`VLAN ${o[O.vlan]}`:"plain";
    out.push(`<tr data-o="${i}"><td><i class="no">${o[O.pt]+1}</i>${esc(D.points[o[O.pt]].label)}${o[O.rep]>1?` <span class="tag" title="seen several times unchanged at this point">×${o[O.rep]}</span>`:""}</td><td class="n">${prev?dur(o[O.dt]-prev[O.dt]):"0"}</td><td class="mono">${c(addr(o[O.src],o[O.sport],arp),p[O.src]!==o[O.src]||p[O.sport]!==o[O.sport])} → ${c(addr(o[O.dst],o[O.dport],arp),p[O.dst]!==o[O.dst]||p[O.dport]!==o[O.dport])}</td><td class="mono" title="${esc(S(o[O.smac])+" → "+S(o[O.dmac]))}">${c(tail(o[O.smac]),p[O.smac]!==o[O.smac])} → ${c(tail(o[O.dmac]),p[O.dmac]!==o[O.dmac])}</td><td class="n">${o[O.ttl]<0?"":c(o[O.ttl],p[O.ttl]!==o[O.ttl])}</td><td>${c(via,S(p[O.tun])!==S(o[O.tun])||p[O.vni]!==o[O.vni])}</td><td class="n">${o[O.no]}</td></tr>`);
    const nt=o[O.note].map(S).filter(x=>meta||!autoNote(x));if(nt.length)out.push(`<tr class="cmr"><td colspan="7">${nt.map(x=>`<span class="cm${autoNote(x)?" pk0 mono":""}">${esc(x)}</span>`).join("")}</td></tr>`);prev=o}
  if(dev.length)out.push(`<tr class="dev"><td colspan="7">${j[J.lost]>=0?"✕ not seen any more":dev.map(d=>d===null?"┄":esc(D.devs[d].name)).join(" ")}</td></tr>`);
  const m=notes(j).some(autoNote)?`<p class="note"><label><input type="checkbox" id="meta"${meta?" checked":""}> Show pktcap-uw metadata (CAPPT)</label></p>`:"";
  return out.join("")+`</table>${m}<p class="note">The circled numbers are capture points, the places where packets were recorded. The replay is slowed down; Elapsed is the measured time since the previous capture point; a negative value is leftover clock error between points. Frame is the frame number in the original file. ┄ marks a stretch that was not captured.${j[J.flags].includes("dup")?" Copies of this packet also reached distributed routers on other hosts; only the main path is shown.":""}</p>`
}
function segs(){
  if(!G.segs.length)return`<p class="note">Capture at two or more points to see the time taken between them.</p>`;const dv=n=>n==null?"":D.devs[n].name;
  return`<table><tr><th>Direction</th><th>Segment</th><th class="n">Packets</th><th class="n">Median</th><th class="n">95%</th><th class="n">Max</th></tr>`+G.segs.map(([b,d,s,u,n,m,p,x,same])=>{const us=v=>(same?"":"~")+dur(v/1000);const through=s[2]!==u[2]||s[1]!==u[1];
    return`<tr><td class="${d?"r":"f"}">${Way[d]}${b?" (back side)":""}</td><td class="w">${esc(D.points[s[0]].label)} → ${esc(D.points[u[0]].label)}${through?`<br><span class="note">inside ${esc(dv(u[1]))}</span>`:""}</td><td class="n">${n}</td><td class="n">${us(m)}</td><td class="n">${us(p)}</td><td class="n">${us(x)}</td></tr>`}).join("")+`</table><p class="note">~ marks segments between nodes with different clocks. The estimated skew has been subtracted, so treat them as approximate.</p>`
}
function tcpTab(){
  if(!G.tcp.length)return`<p class="note">This conversation is not TCP.</p>`;
  const t=v=>v==null?"-":dur(v),b=n=>n<1e4?n+" B":n<1e6?(n/1e3).toFixed(1)+" KB":(n/1e6).toFixed(1)+" MB";
  return`<table><tr><th>Connection</th><th class="n">Network: client side</th><th class="n">Server side</th><th class="n">Requests</th><th class="n">Server response</th><th class="n">Max</th><th class="n">Retx</th><th class="n">Zero window: client</th><th class="n">Server</th><th>MSS</th><th class="n">Sent / received</th><th>End</th></tr>`+
  G.tcp.map(r=>{const net=(r[3]||0)+(r[4]||0),slow=r[7]!=null&&r[7]>5e5&&r[7]>4*net;return`<tr class="pick" data-v="${r[0]}" title="Measured at ${esc(D.points[r[2]].label)}"><td class="mono">${r[1]?"back side ":""}${esc(G.convs[r[0]]?G.convs[r[0]][0]:"")}</td><td class="n">${t(r[3])}</td><td class="n">${t(r[4])}</td><td class="n">${r[5]}</td><td class="n">${t(r[6])}</td><td class="n">${slow?`<span class="chg">${t(r[7])}</span>`:t(r[7])}</td><td class="n">${r[8]||""}</td><td class="n">${r[9]?t(r[9]):""}</td><td class="n">${r[10]?t(r[10]):""}</td><td>${r[11]||"-"} / ${r[12]||"-"}</td><td class="n">${b(r[13])} / ${b(r[14])}</td><td>${r[15]}</td></tr>`}).join("")+
  `</table><p class="note">Network times come from the handshake, split at the capture point closest to the server. Server response is the time from the end of a request to the first byte of the answer, with network time taken off; exchanges with retransmissions are left out. A dash means the handshake was not captured. Click a row to show only that connection.</p>`
}
function pts(){
  return`<table><tr><th class="n">No.</th><th>Capture point</th><th>Host</th><th class="n">Packets</th><th>Range</th><th class="n">Clock skew</th><th>Basis</th></tr>`+D.points.map((p,i)=>`<tr><td class="n">${i+1}</td><td title="${esc(p.file)}">${esc(p.label)}</td><td>${esc(p.host||"-")}</td><td class="n">${p.n}</td><td class="mono">${wall(p.t0)} - ${wall(p.t1)}</td><td class="n">${p.off.toFixed(3)} ms</td><td>${esc(p.clock)}</td></tr>`).join("")+`</table>`+D.points.flatMap((p,i)=>D.points.findIndex(q=>q.file===p.file&&q.about.join()===p.about.join())<i?[]:p.about.map(a=>`<p class="note"><b>${esc(p.file)}</b> ${esc(a)}</p>`)).join("")+D.notes.map(n=>`<p class="note">${esc(n)}</p>`).join("")+
  `<p class="note">Devices are told apart by MAC address. Decoder: ${D.tshark?"built-in plus tshark":"built-in only"}.</p>`
}

/* ---------- controls ---------- */
$("finds").onclick=e=>{const b=e.target.closest("[data-f]");if(!b)return;const f=D.finds[b.dataset.f];document.querySelectorAll("#finds .item,#comments .item,#diffs .item").forEach(x=>x.classList.toggle("on",x===b));if(f.g<0)return;selectGroup(f.g,true);range=f.t==null?null:[f.t,f.t2==null?f.t:f.t2];
  if(f.js.length){go(Math.max(0,view.indexOf(f.js[0])))}else if(f.t!=null)seek(f.t);else go(0,false)};
$("diffs").onclick=e=>{const b=e.target.closest("[data-x]");if(!b)return;const f=C.diffs[b.dataset.x];if(f.g<0&&f.h<0)return;useRun(f.g<0);selectGroup(f.g<0?f.h:f.g);document.querySelector('.tab[data-t=cmp]').click();document.querySelectorAll("aside .item").forEach(x=>{if(!x.dataset.g)x.classList.toggle("on",x===b)})};
$("run").onclick=e=>{const b=e.target.closest("[data-r]");if(!b)return;const p=pairNow(),good=b.dataset.r==="1",i=p?p[good?0:1]:0;useRun(good);selectGroup(i)};
$("svg").onclick=e=>{const n=e.target.closest(".nd");if(n)rename(+n.dataset.n)};
$("side").onclick=e=>{const r=e.target.closest("tr.pick");if(r){$("conv").value=r.dataset.v;$("conv").onchange()}};
$("comments").onclick=e=>{const b=e.target.closest("[data-c]");if(!b)return;const c=D.comments[b.dataset.c];if(c[0]<0)return;document.querySelectorAll("aside .item").forEach(x=>x.classList.toggle("on",x===b));selectGroup(c[0],true);go(Math.max(0,view.indexOf(c[1])),false);b.classList.add("on")};
$("side").onchange=e=>{if(e.target.id==="meta"){meta=e.target.checked;drawSide()}};
$("legend").onmouseover=e=>{const b=e.target.closest("[data-pt]");document.querySelectorAll("#svg .pt").forEach(x=>x.classList.toggle("dim",!!b&&x.dataset.pt!==b.dataset.pt))};
$("legend").onmouseleave=()=>document.querySelectorAll("#svg .pt.dim").forEach(x=>x.classList.remove("dim"));
$("groups").onclick=e=>{const b=e.target.closest("[data-g]");if(b){document.querySelectorAll("#finds .item,#comments .item,#diffs .item").forEach(x=>x.classList.remove("on"));selectGroup(+b.dataset.g)}};
$("gq").oninput=drawGroups;$("conv").onchange=()=>{refilter();go(Math.max(cur,0),false)};$("bad").onchange=()=>{refilter();go(Math.max(cur,0),false)};$("pq").oninput=()=>{refilter();if(cur<0)go(0,false)};
$("list").onscroll=drawList;$("list").onclick=e=>{const b=e.target.closest("[data-i]");if(b){playing=false;paintPlay();go(+b.dataset.i)}};
$("play").onclick=toggle;$("prev").onclick=()=>{playing=false;paintPlay();go(cur-1)};$("next").onclick=()=>{playing=false;paintPlay();go(cur+1)};
$("mode").onchange=()=>{const p=playing;playing=false;go(Math.max(cur,0),false);if(p)toggle()};
$("nextbad").onclick=()=>{playing=false;paintPlay();for(let k=1;k<=view.length;k++){const i=(cur+k)%view.length;if(isBad(D.js[view[i]])&&!(k===1&&false)){go(i);return}}clearFlights();$("hudt").textContent="No problem packets in this conversation"};
$("tl").onclick=e=>{const r=e.target.getBoundingClientRect();seek((e.clientX-r.left)/r.width*D.span)};
document.querySelectorAll(".tab").forEach(b=>b.onclick=()=>{tab=b.dataset.t;document.querySelectorAll(".tab").forEach(x=>x.classList.toggle("on",x===b));drawSide()});
document.onkeydown=e=>{if($("dlg").open||/INPUT|SELECT|TEXTAREA/.test(e.target.tagName))return;if(e.key===" "){if(e.target.tagName==="BUTTON")e.target.blur();e.preventDefault();toggle()}else if(e.key==="ArrowRight"){e.preventDefault();$("next").click()}else if(e.key==="ArrowLeft"){e.preventDefault();$("prev").click()}};
let rz;onresize=()=>{clearTimeout(rz);rz=setTimeout(()=>{drawGraph();go(cur,false)},120)};
const headline=()=>`${cnt(D.points.length,"capture point")} / ${cnt(D.points.reduce((a,p)=>a+p.n,0),"sighting")} / ${(D.span/1e6).toFixed(1)} s`;
$("h1").textContent=D.title;$("run").hidden=!C;document.querySelector(".tab[data-t=cmp]").hidden=!C;drawDiffs();useRun(false);selectGroup(0);if(C)document.querySelector(".tab[data-t=cmp]").click();
</script>
</body>
</html>
'''

UPLOAD_HTML = r'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>pcap-path</title>
<style>
:root{--bg:#f5f6f8;--panel:#fff;--line:#d9dde3;--text:#1b2330;--mute:#5d6878;--soft:#eef1f5;--fwd:#1d5fd1;--on:#fff;--bad:#c81e3a}
@media (prefers-color-scheme:dark){:root{--bg:#12161d;--panel:#1a202a;--line:#313b4a;--text:#e5e9f0;--mute:#9ba7b8;--soft:#232b37;--fwd:#6ea3ff;--on:#0d1420;--bad:#ff6b81}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,"Segoe UI",sans-serif}
main{max-width:860px;margin:0 auto;padding:28px 16px 60px;display:grid;grid-template-columns:minmax(0,1fr);gap:18px}
h1{font-size:20px;margin:0}h2{font-size:14px;margin:0 0 6px}p{margin:0;color:var(--mute)}
button,input,select,textarea{font:inherit;color:inherit;background:var(--panel);border:1px solid var(--line);border-radius:5px;padding:5px 9px;width:100%;min-width:0}
button{cursor:pointer;width:auto}button:hover{background:var(--soft)}button:disabled{opacity:.5;cursor:default}
:focus-visible{outline:2px solid var(--fwd);outline-offset:1px}
#drop{display:block;border:2px dashed var(--line);border-radius:8px;background:var(--panel);padding:30px 16px;text-align:center;cursor:pointer}
#drop.over,#drop:focus-within{border-color:var(--fwd);background:var(--soft)}
#pick{position:absolute;opacity:0;width:1px;height:1px}
table{width:100%;border-collapse:collapse}th{text-align:left;font-size:12px;color:var(--mute);font-weight:600}th,td{padding:4px 8px 4px 0}
td.f{overflow-wrap:anywhere}td.s{white-space:nowrap;color:var(--mute)}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}@media (max-width:600px){.grid{grid-template-columns:1fr}}
label.l{display:block;font-size:12px;color:var(--mute)}label.l>*{color:var(--text);font-size:14px}
label.c{display:flex;gap:6px;align-items:center}label.c input{width:auto;flex:none}
textarea{height:76px;resize:vertical}
#go{background:var(--fwd);color:var(--on);border-color:var(--fwd);padding:8px 26px;font-weight:600}
progress{width:100%;height:8px}
#msg.bad{color:var(--bad)}
pre{overflow:auto;background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:10px;font-size:12px;max-height:420px;margin:0}
.old{display:flex;gap:10px;align-items:center;padding:4px 0;border-bottom:1px solid var(--line);flex-wrap:wrap}.old span{flex:1;overflow-wrap:anywhere}
a{color:var(--fwd)}
[hidden]{display:none!important}
</style>
</head>
<body>
<main>
  <div><h1>Packet path</h1><p>Draws the network path of captured traffic and replays the packets on it. Files captured at several points at the same time are overlaid.</p></div>
  <label id="drop"><b>Drop capture files here, or click to choose</b><br>pcap / pcapng, also .gz. Up to <span id="lim"></span> MB in total<input type="file" id="pick" multiple></label>
  <section id="files" hidden>
    <h2>Capture points</h2>
    <table><thead><tr><th>File</th><th>Size</th><th>Host</th><th>Point</th><th>Run</th><th></th></tr></thead><tbody id="rows"></tbody></table>
    <p>Give files captured on the same machine the same host name. Left empty, both are taken from the file name. To see what changed, also add captures from when it worked and mark them as the good run.</p>
    <h2 style="margin-top:16px">Time range</h2>
    <p id="span" role="status"></p>
    <div class="grid" style="margin:6px 0">
      <label class="l">From (empty: the start)<input id="from" placeholder="14:05:30, or 90 for 90 s after the start" autocomplete="off"></label>
      <label class="l">To (empty: the end)<input id="to" placeholder="14:10" autocomplete="off"></label>
    </div>
    <p>If you know when the problem happened, a few minutes around it make the analysis faster, and possible at all for very large captures. Add the date (2026-01-31 14:05) when the capture spans several days. The good run is always used whole.</p>
  </section>
  <details><summary>Options</summary>
    <div class="grid" style="margin-top:10px">
      <label class="l">Only these IPs, before or after NAT<input id="ip" placeholder="10.20.0.11, 10.0.0.5"></label>
      <label class="l">Only these ports<input id="port" placeholder="80, 443"></label>
      <label class="l">Names, one per line (remembered in this browser)<textarea id="names" placeholder="10.30.0.21 client&#10;00:50:56:00:00:01 vna1"></textarea></label>
      <div><label class="l">Title<input id="title" maxlength="120"></label><br><label class="c"><input type="checkbox" id="clock" checked>Correct clock skew between hosts</label>
      <label class="c"><input type="checkbox" id="extract">Also make a pcapng of the problems, with comments for Wireshark (holds payload data, kept on the server as long as the result)</label>
      <label class="c" style="padding-left:20px">Seconds kept before and after each problem<input id="around" type="number" min="0" max="3600" step="any" value="2" style="width:80px"></label>
      <label class="c"><input type="checkbox" id="anon">Anonymize addresses and names, for passing the result on</label><br>
      <label class="l">Most packets to put in the page (all are analyzed; more make it heavier)<input id="maxp" type="number" min="100" max="500000" step="100" value="40000"></label></div>
    </div>
  </details>
  <div><button id="go" disabled>Analyze</button></div>
  <section id="work" hidden><p id="msg" role="status"></p><progress id="bar" max="1" value="0"></progress></section>
  <section id="res" hidden><h2>Result</h2><p><a id="open" target="_blank" rel="noopener">Open the diagram</a> &nbsp; <a id="save">Download as one HTML file</a> &nbsp; <a id="cut">Problem packets (pcapng)</a><a id="key">Key to the anonymized names (keep it to yourself)</a></p><br><pre id="text"></pre></section>
  <section id="hist" hidden><h2>Earlier results from this browser</h2><div id="olds"></div></section>
  <p>Captures are deleted as soon as they have been analyzed, apart from the pcapng of the problems if you ask for it. Results are deleted after <span id="keep"></span> hours, or when the server restarts. Anyone who has the link to a result can open it. A result holds IP and MAC addresses, HTTP paths, DNS and TLS server names, and packet comments, but no payload data. Anonymized results replace addresses and names, and leave out URLs and comments; times, ports, VLANs and VNIs stay.</p>
</main>
<script>
"use strict";
const LIMIT=@@LIMIT@@,KEEP=@@KEEP@@,$=i=>document.getElementById(i);
const esc=s=>String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const size=n=>n<1e6?Math.max(1,Math.round(n/1e3))+" KB":(n/1e6).toFixed(1)+" MB";
let list=[],busy=false;
$("lim").textContent=LIMIT/1e6;$("keep").textContent=KEEP;
function draw(){
  $("files").hidden=!list.length;$("go").disabled=busy||!list.length;
  $("rows").innerHTML=list.map((x,i)=>`<tr><td class="f">${esc(x.file.name)}</td><td class="s">${size(x.file.size)}</td><td><input data-i="${i}" data-k="host" value="${esc(x.host)}" placeholder="esx1" aria-label="Host of ${esc(x.file.name)}"></td><td><input data-i="${i}" data-k="point" value="${esc(x.point)}" placeholder="vmnic1" aria-label="Point of ${esc(x.file.name)}"></td><td><select data-i="${i}" data-k="good" aria-label="Run of ${esc(x.file.name)}"><option value="">Problem</option><option value="1"${x.good?" selected":""}>Good</option></select></td><td><button data-x="${i}" aria-label="Remove ${esc(x.file.name)}">Remove</button></td></tr>`).join("")
}
function add(fs){if(busy)return;for(const f of fs){const x={file:f,host:"",point:"",good:""};list.push(x);times(f).then(r=>x.span=r,()=>x.span=null).then(span)}draw();span();say("")}
/* first and last packet time of a capture, read in the browser: only the headers matter, nothing is sent */
async function times(file){
  let W=null,base=0,lo=Infinity,hi=-Infinity;
  const has=(p,n)=>W&&p>=base&&p+n<=base+W.byteLength;
  const need=async(p,n)=>{W=new DataView(await file.slice(p,p+Math.max(1<<22,n)).arrayBuffer());base=p;return has(p,n)};
  const u32=(p,le)=>W.getUint32(p-base,le),u16=(p,le)=>W.getUint16(p-base,le),seen=t=>{if(t>0){if(t<lo)lo=t;if(t>hi)hi=t}};
  if(!await need(0,24))return null;
  const m=u32(0,false),kind={0xd4c3b2a1:[true,1e6],0xa1b2c3d4:[false,1e6],0x4d3cb2a1:[true,1e9],0xa1b23c4d:[false,1e9]}[m];
  if(kind){const[le,div]=kind;for(let p=24;has(p,16)||await need(p,16);p+=16+u32(p+8,le))seen(u32(p,le)+u32(p+4,le)/div)}
  else if(m===0x0a0d0d0a){let le=true,ifs=[];
    for(let p=0;has(p,28)||await need(p,28);){
      const ty=u32(p,le);if(ty===0x0a0d0d0a){le=u32(p+8,true)===0x1a2b3c4d;ifs=[]}
      const len=u32(p+4,le);if(len<12||len%4)break;
      if(ty===1){if(!has(p,len)&&!await need(p,len))break;let res=1e6,off=0;
        for(let q=p+16;q+4<=p+len-4;){const c=u16(q,le),n=u16(q+2,le);if(!c)break;if(c===9&&n){const v=W.getUint8(q+4-base);res=v&128?2**(v&127):10**v}
          if(c===14&&n>=8)off=Number(W.getBigInt64(q+4-base,le));q+=4+(n+3>>2)*4}
        ifs.push([res,off])}
      else if(ty===6||ty===2){const i=ifs[ty===6?u32(p+8,le):u16(p+8,le)]||[1e6,0];seen((u32(p+12,le)*4294967296+u32(p+16,le))/i[0]+i[1])}
      p+=len}}
  else return null;
  return hi<lo?null:[lo,hi]
}
let start=null;
const two=n=>String(n).padStart(2,"0"),day=d=>`${d.getFullYear()}-${two(d.getMonth()+1)}-${two(d.getDate())}`,clock=d=>`${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
const zone=()=>{const m=-new Date(start===null?Date.now():start*1e3).getTimezoneOffset(),a=Math.abs(m);return(m<0?"-":"+")+two(Math.floor(a/60))+":"+two(a%60)};
function span(){
  const w=list.filter(x=>!x.good),r=w.map(x=>x.span);start=null;if(!w.length)return $("span").textContent="";
  if(r.includes(undefined))return $("span").textContent="Reading the times of the captures";
  const ok=r.filter(Boolean),z=()=>` Times are in the time zone of this browser (${zone()}).`;
  if(!ok.length)return $("span").textContent="The times of these files cannot be read here (compressed, or not a capture)."+z();
  start=Math.min(...ok.map(x=>x[0]));const a=new Date(start*1e3),b=new Date(Math.max(...ok.map(x=>x[1]))*1e3),s=Math.round((b-a)/1e3);
  $("span").textContent=`Captured ${day(a)} ${clock(a)} to ${day(a)===day(b)?"":day(b)+" "}${clock(b)} (${s<120?s+" s":s<7200?Math.round(s/60)+" min":(s/3600).toFixed(1)+" h"})`+(ok.length<r.length?", without the compressed files.":".")+z()
}
const WHEN=/^(\+?\d+(\.\d+)?|(\d{4}-\d\d?-\d\d?[T ]+)?\d{1,2}:\d\d(:\d\d(\.\d{1,9})?)?)$/;
function say(t,bad){$("work").hidden=!t;$("msg").textContent=t;$("msg").className=bad?"bad":"";$("bar").hidden=!!bad}
$("rows").oninput=e=>{const d=e.target.dataset;list[d.i][d.k]=e.target.value;if(d.k==="good")span()};
$("rows").onclick=e=>{const b=e.target.closest("[data-x]");if(b&&!busy){list.splice(+b.dataset.x,1);draw();span()}};
$("pick").onchange=e=>{add(e.target.files);e.target.value=""};
document.ondragover=e=>{e.preventDefault();$("drop").classList.add("over")};
document.ondragleave=e=>{if(!e.relatedTarget)$("drop").classList.remove("over")};
document.ondrop=e=>{e.preventDefault();$("drop").classList.remove("over");add(e.dataTransfer.files)};
function call(method,url,body,progress){
  return new Promise((ok,no)=>{const x=new XMLHttpRequest();x.open(method,url);x.setRequestHeader("X-Pcap-Path","1");
    if(progress)x.upload.onprogress=e=>progress(e.loaded);
    x.onload=()=>{let r={};try{r=JSON.parse(x.responseText)}catch(e){}x.status===200?ok(r):no(new Error(r.error||"The server answered "+x.status))};
    x.onerror=()=>no(new Error("The connection to the server was lost"));x.send(body)})
}
$("go").onclick=async()=>{
  const total=list.reduce((a,x)=>a+x.file.size,0);
  if(total>LIMIT)return say(`Too large: ${size(total)}. The limit is ${LIMIT/1e6} MB in total.`,true);
  for(const[k,n]of[["from","From"],["to","To"]])if($(k).value.trim()&&!WHEN.test($(k).value.trim())){$(k).focus();return say(`${n} must be a time such as 14:05 or 2026-01-31 14:05:30, or seconds from the start of the capture.`,true)}
  busy=true;draw();$("res").hidden=true;let id=null;
  try{
    id=(await call("POST","job")).id;const files=[];let sent=0;
    for(const x of list){
      say(`Uploading ${x.file.name}`);
      const r=await call("POST",`job/${id}/file?name=${encodeURIComponent(x.file.name)}`,x.file,n=>{$("bar").value=(sent+n)/(total||1)});
      sent+=x.file.size;files.push({n:r.n,host:x.host,point:x.point,good:!!x.good})}
    await call("POST",`job/${id}/run`,JSON.stringify({files,ip:$("ip").value,port:$("port").value,from:$("from").value,to:$("to").value,tz:zone(),around:$("extract").checked?$("around").value:"","max-packets":$("maxp").value,names:$("names").value,title:$("title").value,clock:$("clock").checked,extract:$("extract").checked,anonymize:$("anon").checked}));
    let s;$("bar").removeAttribute("value");
    for(let ms=300;;ms=Math.min(2000,ms*1.3)){s=await call("GET","job/"+id);if(s.state==="done"||s.state==="failed")break;
      say(s.state==="waiting"&&s.ahead?`Waiting: ${s.ahead} ${s.ahead===1?"analysis":"analyses"} ahead of yours`:"Analyzing");await new Promise(r=>setTimeout(r,ms))}
    if(s.state==="failed"){const t=s.text.replace(/^error: /,"");id&&call("DELETE","job/"+id).catch(()=>{});throw new Error(t)}
    say("");show(id,s.text,s.extras);remember(id,$("title").value||list.map(x=>x.file.name).join(", "))
  }catch(e){say(e.message,true)}
  $("bar").value=0;busy=false;draw()
};
function show(id,text,ex){$("cut").hidden=!ex.includes("pcapng");$("cut").href="r/"+id+"?pcapng";$("key").hidden=!ex.includes("key");$("key").href="r/"+id+"?key";$("res").hidden=false;$("open").href="r/"+id;$("save").href="r/"+id+"?download";$("text").textContent=text.trim();$("res").scrollIntoView({block:"nearest"})}

/* links to earlier results are kept only in this browser */
const load=()=>{try{return JSON.parse(localStorage.getItem("pcap-path")||"[]").filter(x=>Date.now()-x.t<KEEP*36e5)}catch(e){return[]}};
const store=a=>{try{localStorage.setItem("pcap-path",JSON.stringify(a.slice(0,30)))}catch(e){}olds()};
const remember=(id,name)=>store([{id,name:name.slice(0,160),t:Date.now()},...load()]);
function olds(){const a=load();$("hist").hidden=!a.length;$("olds").innerHTML=a.map(x=>`<div class="old"><span><a href="r/${encodeURIComponent(x.id)}" target="_blank" rel="noopener">${esc(x.name)}</a></span><small>${new Date(x.t).toLocaleString()}</small><button data-d="${esc(x.id)}" aria-label="Delete ${esc(x.name)}">Delete</button></div>`).join("")}
$("olds").onclick=async e=>{const b=e.target.closest("[data-d]");if(!b)return;const id=b.dataset.d;try{await call("DELETE","job/"+id)}catch(x){if(!/already deleted/.test(x.message))return say(x.message,true)}
  if($("open").href.endsWith(id))$("res").hidden=true;store(load().filter(x=>x.id!==id))};
/* device names and the anonymize / extract choice */
try{$("names").value=localStorage.getItem("pcap-path-names")||""}catch(e){}
$("names").oninput=e=>{try{localStorage.setItem("pcap-path-names",e.target.value)}catch(x){}};
$("anon").onchange=e=>{$("extract").disabled=e.target.checked;if(e.target.checked)$("extract").checked=false};
olds();draw();
</script>
</body>
</html>
'''

# ----------------------------------------------------------------- serve.py
# Upload page. Each analysis runs this same script as a child process, so a bad capture cannot take the server down.
import base64
import hmac
import http.server
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

SPARE = 300 * 10**6                                      # disk space that uploads never use
_WHEN = r"(\+?\d+(\.\d+)?|(\d{4}-\d\d?-\d\d?[T ])?\d{1,2}:\d\d(:\d\d(\.\d{1,9})?)?)$"
IDLE = 3600                                              # an upload that is never analyzed is dropped after this


def clean_name(s, n=80):
    """A file name or label that is safe as a path component and as [HOST:]POINT=FILE."""
    s = re.sub(r"[^\w.+() -]", "_", str(s).replace("\\", "/").rsplit("/", 1)[-1]).strip()
    return s.lstrip(".-")[:n].strip()


class Job:
    def __init__(self, root):
        self.id = secrets.token_urlsafe(16)              # the link is the key to the result, so it must not be guessable
        self.dir = os.path.join(root, self.id)
        os.mkdir(self.dir, 0o700)
        self.files, self.size, self.used = {}, 0, time.time()
        self.state, self.text, self.name = "new", "", "pcap-path"
        self.lock = threading.Lock()

    def out(self):
        return os.path.join(self.dir, "result.html")

    def extras(self):
        """Files that go with the result: query name -> (path, download name)."""
        c = {"pcapng": ("problems.pcapng", self.name + "-problems.pcapng"), "key": ("result.html.key.txt", self.name + "-key.txt")}
        return {k: (os.path.join(self.dir, p), n) for k, (p, n) in c.items() if os.path.exists(os.path.join(self.dir, p))}


class Web:
    def __init__(self, args, root):
        self.root, self.jobs, self.lock = root, {}, threading.Lock()
        self.limit, self.keep, self.timeout = args.max_upload * 10**6, args.keep * 3600, args.timeout
        self.tshark = not args.no_tshark
        self.line, self.turn = [], threading.Condition()  # one analysis at a time, in the order they came
        self.password = None
        if args.password_file:
            with open(args.password_file, encoding="utf-8") as f:
                self.password = f.readline().strip().encode()
            if not self.password:
                raise CaptureError("the password file is empty: %s" % args.password_file)

    def new(self):
        self.purge()
        j = Job(self.root)
        with self.lock:
            self.jobs[j.id] = j
        return j

    def drop(self, j):
        with self.lock:
            self.jobs.pop(j.id, None)
        shutil.rmtree(j.dir, ignore_errors=True)

    def purge(self):
        now = time.time()
        with self.lock:
            old = [j for j in self.jobs.values() if j.state not in ("waiting", "running")
                   and now - j.used > (IDLE if j.state == "new" else self.keep)]
        for j in old:
            self.drop(j)

    def command(self, j, q):
        """Child process arguments. Everything from the browser goes in as --opt=value or after "--"."""
        cmd = [sys.executable, os.path.abspath(__file__), "-o", "result.html"]
        for opt in ("ip", "port"):
            for v in re.split(r"[\s,]+", str(q.get(opt) or "").strip()):
                if v:
                    try:
                        cmd.append("--%s=%s" % (opt, ipaddress.ip_address(v) if opt == "ip" else int(v)))
                    except ValueError:
                        raise CaptureError("not a valid %s: %s" % ("IP address" if opt == "ip" else "port", v[:60]))
        for opt, ok in (("from", _WHEN), ("to", _WHEN), ("tz", r"[+-]\d\d:\d\d$"), ("around", r"\d{1,4}(\.\d+)?$"), ("max-packets", r"\d{1,6}$")):
            v = " ".join(str(q.get(opt) or "").split())
            if v:
                if not re.match(ok, v):
                    raise CaptureError("not a valid value for %s: %s" % ({"from": "From", "to": "To"}.get(opt, opt), v[:60]))
                cmd.append("--%s=%s" % (opt, v))
        names = str(q.get("names") or "").replace("=", " ")
        if names.strip():
            with open(os.path.join(j.dir, "names.txt"), "w", encoding="utf-8") as f:
                f.write(names)
            cmd.append("--names=names.txt")
        title = " ".join(str(q.get("title") or "").split())[:120]
        if title:
            cmd.append("--title=" + title)
            j.name = clean_name(title) or j.name
        if q.get("clock") is False:
            cmd.append("--no-clock")
        if not self.tshark:
            cmd.append("--no-tshark")
        if q.get("anonymize"):
            cmd.append("--anonymize")
        elif q.get("extract"):
            cmd.append("--extract=problems.pcapng")
        good, bad = [], []
        for f in q.get("files") or []:
            path = j.files.get(str(f.get("n")))
            if path is None:
                raise CaptureError("a file is missing, upload it again.")
            host, point = clean_name(f.get("host") or ""), clean_name(f.get("point") or "")
            if host and not point:
                point = guess_labels([path])[0][0]
            (good if f.get("good") else bad).append("%s%s=%s" % (host + ":" if host else "", point, path) if point else path)
        if not bad:
            raise CaptureError("only captures of the good run were given. Mark the others as the problem run." if good else "no files were uploaded.")
        return cmd + ["--good=" + x for x in good] + ["--"] + bad

    def ahead(self, j):
        """How many analyses come before this one."""
        with self.turn:
            return self.line.index(j) if j in self.line else 0

    def run(self, j, cmd):
        with self.turn:
            self.turn.wait_for(lambda: self.line[0] is j)
        try:
            j.state = "running"
            self.analyze(j, cmd)
        finally:
            with self.turn:
                self.line.remove(j)
                self.turn.notify_all()

    def analyze(self, j, cmd):
        try:
            r = subprocess.run(cmd, cwd=j.dir, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=self.timeout, env=dict(os.environ, PCAP_PATH_CHILD="1", PYTHONIOENCODING="utf-8"))
            err = r.stderr.decode("utf-8", "replace").strip()
            if r.returncode == 0 and os.path.exists(j.out()):
                state, text = "done", (err + "\n" if err else "") + r.stdout.decode("utf-8", "replace").split("\nWrote ")[0].split("\nNo findings, so ")[0]
            elif r.returncode == 2 and err:
                state, text = "failed", err
            else:
                state, text = "failed", "error: the analysis stopped unexpectedly (%s)." % (err.splitlines() or ["exit %d" % r.returncode])[-1][:200]
        except subprocess.TimeoutExpired:
            state, text = "failed", "error: stopped after %d seconds. Try a smaller capture." % self.timeout
        except OSError as e:
            state, text = "failed", "error: %s" % e.strerror
        for d in j.files.values():                   # the captures themselves are not kept
            shutil.rmtree(os.path.join(j.dir, os.path.dirname(d)), ignore_errors=True)
            text = text.replace(os.path.dirname(d) + "/", "")
        j.files, j.used, j.text, j.state = {}, time.time(), text, state


def limit_memory():
    """In the child: fail with a message before the machine starts swapping."""
    try:
        import resource
        top = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") * 3 // 4
        resource.setrlimit(resource.RLIMIT_AS, (top, top))
    except (ImportError, ValueError, OSError):
        pass


class Handler(http.server.BaseHTTPRequestHandler):
    web = None
    timeout = 120
    server_version, sys_version = "pcap-path", ""

    def log_message(self, fmt, *a):                      # links are secret, so log no paths
        pass

    def reply(self, code, body=b"", ctype="application/json", head=()):
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        for k, v in (("Content-Type", ctype + "; charset=utf-8"), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"),
                     ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer")) + tuple(head):
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def allowed(self):
        w = self.web
        if w.password is not None:
            try:
                got = base64.b64decode(self.headers.get("Authorization", "").partition("Basic ")[2]).partition(b":")[2]
            except ValueError:
                got = b""
            if not hmac.compare_digest(got, w.password):
                time.sleep(.5)
                self.reply(401, {"error": "password required"}, head=(("WWW-Authenticate", 'Basic realm="pcap-path", charset="UTF-8"'),))
                return False
        # Other web sites cannot send this header without a preflight, which is never granted
        if self.command not in ("GET", "HEAD") and self.headers.get("X-Pcap-Path") != "1":
            self.reply(403, {"error": "forbidden"})
            return False
        return True

    def job(self, i):
        self.web.purge()
        return self.web.jobs.get(i)

    def body_size(self):
        n = self.headers.get("Content-Length", "")
        return int(n) if n.isdigit() else None

    def do_GET(self):
        if not self.allowed():
            return
        url = urllib.parse.urlsplit(self.path)
        p = url.path.strip("/").split("/")
        if p == [""]:
            page = UPLOAD_HTML.replace("@@LIMIT@@", str(self.web.limit)).replace("@@KEEP@@", "%g" % (self.web.keep / 3600))
            return self.reply(200, page.encode(), "text/html", (("Content-Security-Policy",
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),))
        j = self.job(p[1]) if len(p) == 2 else None
        if j and p[0] == "job":
            return self.reply(200, {"state": j.state, "ahead": self.web.ahead(j), "text": j.text, "extras": sorted(j.extras()) if j.state == "done" else []})
        if j and p[0] == "r" and j.state == "done" and url.query in ("pcapng", "key"):
            got = j.extras().get(url.query)
            if not got:
                return self.reply(404, b"There is no such file.", "text/plain")
            with open(got[0], "rb") as f:
                body = f.read()
            return self.reply(200, body, "application/octet-stream", (("Content-Disposition", "attachment; filename*=UTF-8''%s" % urllib.parse.quote(got[1])),))
        if j and p[0] == "r" and j.state == "done":
            with open(j.out(), "rb") as f:
                body = f.read()
            # sandbox: the report can run its own script but cannot reach this server
            head = [("Content-Security-Policy", "sandbox allow-scripts allow-downloads; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:")]
            if url.query == "download":
                head.append(("Content-Disposition", "attachment; filename*=UTF-8''%s.html" % urllib.parse.quote(j.name)))
            return self.reply(200, body, "text/html", head)
        if p[0] == "r":
            return self.reply(404, b"This result does not exist or has been deleted.", "text/plain")
        self.reply(404, {"error": "not found or already deleted"})

    do_HEAD = do_GET

    def do_DELETE(self):
        if not self.allowed():
            return
        p = self.path.strip("/").split("/")
        j = self.job(p[1]) if len(p) == 2 and p[0] == "job" else None
        if not j:
            return self.reply(404, {"error": "not found or already deleted"})
        if j.state in ("waiting", "running"):
            return self.reply(409, {"error": "the analysis is still running"})
        self.web.drop(j)
        self.reply(200, {})

    def do_POST(self):
        if not self.allowed():
            return
        url = urllib.parse.urlsplit(self.path)
        p = url.path.strip("/").split("/")
        if p == ["job"]:
            return self.reply(200, {"id": self.web.new().id})
        j = self.job(p[1]) if len(p) == 3 and p[0] == "job" else None
        if not j:
            return self.reply(404, {"error": "not found or already deleted"})
        if p[2] == "file":
            return self.upload(j, urllib.parse.parse_qs(url.query).get("name", [""])[0])
        if p[2] == "run":
            return self.start(j)
        self.reply(404, {"error": "not found"})

    def upload(self, j, name):
        n = self.body_size()
        if n is None:
            return self.reply(411, {"error": "length required"})
        with j.lock:                                     # reserve the space first, so parallel uploads cannot pass the limit together
            if j.state != "new":
                return self.reply(409, {"error": "this analysis has already started"})
            if j.size + n > self.web.limit:
                return self.reply(413, {"error": "too large: the limit is %d MB per analysis" % (self.web.limit // 10**6)})
            if shutil.disk_usage(self.web.root).free < n + SPARE:
                return self.reply(507, {"error": "the server is short of disk space"})
            j.size += n
            key = secrets.token_hex(4)
            os.mkdir(os.path.join(j.dir, key))
        path = os.path.join(key, clean_name(name) or "capture.pcap")
        left = n
        try:
            with open(os.path.join(j.dir, path), "wb") as f:
                while left:
                    b = self.rfile.read(min(left, 1 << 20))
                    if not b:
                        break
                    f.write(b)
                    left -= len(b)
        except OSError:                                  # the browser went away, or the disk filled up
            pass
        if left:
            shutil.rmtree(os.path.join(j.dir, key), ignore_errors=True)
            j.size -= n
            return self.reply(400, {"error": "the upload was interrupted"})
        j.files[key], j.used = path, time.time()
        self.reply(200, {"n": key})

    def start(self, j):
        n = self.body_size()
        if n is None or n > 10**6:
            return self.reply(413, {"error": "request too large"})
        try:
            q = json.loads(self.rfile.read(n))
            with j.lock:
                if j.state != "new":
                    return self.reply(409, {"error": "this analysis has already started"})
                cmd = self.web.command(j, q)
                j.state = "waiting"
                with self.web.turn:
                    self.web.line.append(j)
        except CaptureError as e:
            return self.reply(400, {"error": str(e)})
        except (ValueError, AttributeError, TypeError):
            return self.reply(400, {"error": "bad request"})
        threading.Thread(target=self.web.run, args=(j, cmd), daemon=True).start()
        self.reply(200, {})


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128                             # browsers that connect at the same moment wait here

    def handle_error(self, request, client_address):     # a browser that closed the connection is not news
        if not isinstance(sys.exc_info()[1], OSError):
            super().handle_error(request, client_address)


def serve(args, say):
    host, _, port = args.serve.rpartition(":")
    host = host.strip("[]") or "127.0.0.1"
    if not port.isdigit() or int(port) > 65535:
        raise CaptureError("--serve must look like 8080 or 0.0.0.0:8080")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    root = tempfile.mkdtemp(prefix="pcap-path-")         # mode 0700, removed on exit
    try:
        web = Web(args, root)
        h = type("H", (Handler,), {"web": web})
        cls = type("S", (Server,), {"address_family": socket.AF_INET6}) if ":" in host else Server
        with cls((host, int(port)), h) as s:
            def tidy():
                while True:
                    time.sleep(60)
                    web.purge()
            threading.Thread(target=tidy, daemon=True).start()
            say("Upload page: http://%s:%d/  (Ctrl-C to stop; uploads and results are then deleted)" % ("[%s]" % host if ":" in host else host, s.server_address[1]))
            if web.password is None and host not in ("127.0.0.1", "::1", "localhost"):
                say("No password is set: anyone who can reach this port can upload. See --password-file.")
            s.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        shutil.rmtree(root, ignore_errors=True)
    return 0

# ------------------------------------------------------------------- cli.py
# Command line, tshark call, HTML and text output.
import argparse
import datetime
import glob
import json
import os
import shutil
import subprocess
import sys

VERSION = "2.1.1"
EXTS = (".pcap", ".pcapng", ".cap", ".pcap.gz", ".pcapng.gz", ".cap.gz")
SEV = {"high": "HIGH", "mid": "WARN", "low": "INFO"}


def expand(specs):
    """Turn arguments into (label, host, path). Accepts [host:]point=file, a file, or a directory."""
    named, plain = [], []
    for s in specs:
        if os.path.isdir(s):
            for p in sorted(glob.glob(os.path.join(s, "**", "*"), recursive=True)):
                if p.lower().endswith(EXTS):
                    plain.append(p)
        elif os.path.exists(s):
            plain.append(s)
        elif "=" in s:
            lab, path = s.split("=", 1)
            if not os.path.exists(path):
                raise CaptureError("file not found: %s" % path)
            host, _, pt = lab.rpartition(":")
            named.append((("%s %s" % (host, pt)).strip(), host, path))
        else:
            raise CaptureError("file not found: %s" % s)
    out = list(named)
    g = guess_labels(plain)
    toks = [re.split(r"[-_]", lab) for lab, _ in g]
    common = set(toks[0]).intersection(*toks[1:]) if len(toks) > 1 else set()
    labs = [" ".join(t for t in tk if t not in common) or lab for tk, (lab, _) in zip(toks, g)]
    if len(set(labs)) < len(labs):                       # same file name in different directories
        labs = [os.path.basename(os.path.dirname(os.path.abspath(p))) + "/" + x for p, x in zip(plain, labs)]
    for p, lab, (_, host) in zip(plain, labs, g):
        out.append((lab, host, p))
    return out


def check_outputs(args):
    """Stop before any work if a file to be written is one of the files read (also through a link), or two outputs are one file."""
    inputs = [p for _, _, p in expand(args.files + args.good)] + ([args.names] if args.names else [])
    outs = [("-o", args.out)] + ([("the key file of --anonymize", args.out + ".key.txt")] if args.anonymize else []) + (
        [("--extract", args.extract)] if args.extract else [])
    for opt, out in outs:
        for p in inputs:
            if os.path.exists(out) and os.path.exists(p) and os.path.samefile(p, out):
                raise CaptureError("%s would overwrite an input file: %s" % (opt, out))
    if args.extract and os.path.realpath(args.extract) == os.path.realpath(args.out):
        raise CaptureError("-o and --extract name the same file: %s" % args.out)


class Window:
    """Time range given with --from / --to. Times are those written in the files, before clock correction."""

    def __init__(self, args, specs):
        self.args, self.zone, self.kept, self.all, self.last = args, zone(args.tz), 0, 0, 0
        first = [t for t in (next((r[1] for r in read_capture(p)), 0) for _, _, p in expand(specs)) if t]
        self.base = self.first = min(first, default=0)
        self.a = self.when("--from", args.start) if args.start else None
        if self.a is not None and self.a <= self.base:
            self.a = None                                # also keeps packets that are not in time order
        self.b = self.when("--to", args.stop) if args.stop else None
        self.skipped = []
        if self.a is not None and self.b is not None and self.b < self.a:
            if _CLOCK.match(args.stop.strip()):          # 23:50 to 00:10
                self.b += 86400 * SEC
            else:
                raise CaptureError("--to is earlier than --from.")

    def when(self, opt, s):
        s = s.strip()
        if re.match(r"\+?\d+(\.\d+)?$", s):
            return self.base + int(float(s) * SEC)
        m = _CLOCK.match(s)
        if not m:
            raise CaptureError("%s must be a time such as 14:05, 14:05:30.5 or \"2026-01-31 14:05:30\", or seconds from the start of the capture: %s" % (opt, s[:60]))
        day, hh, mm, ss, frac = m.groups()
        try:
            start = datetime.datetime.fromtimestamp(self.base // SEC, self.zone)
            d = datetime.datetime.strptime(day, "%Y-%m-%d") if day else start
            t = datetime.datetime(d.year, d.month, d.day, int(hh), int(mm), int(ss or 0), tzinfo=self.zone)
            if not day and start - t > datetime.timedelta(hours=12):   # past midnight
                t += datetime.timedelta(days=1)
            return int(t.timestamp()) * SEC + int((frac or "").ljust(9, "0"))
        except (ValueError, OverflowError, OSError):
            raise CaptureError("%s is not a valid time: %s" % (opt, s[:60]))

    def has(self, t):
        self.all += 1
        self.first, self.last = min(self.first, t or self.first), max(self.last, t)
        ok = (self.a is None or t >= self.a) and (self.b is None or t <= self.b)
        self.kept += ok
        return ok

    def show(self, t):
        try:
            return "the start" if t is None else datetime.datetime.fromtimestamp(t // SEC, self.zone).strftime("%Y-%m-%d %H:%M:%S") + (".%03d" % (t % SEC // MS)).replace(".000", "")
        except (ValueError, OverflowError, OSError):     # a damaged file can hold any date
            return "%.3f s" % (t / SEC)

    def text(self):
        return "Only the time range from %s to %s was analyzed: %d of %s." % (self.show(self.a), "the end" if self.b is None else self.show(self.b), self.kept, cnt(self.all, "packet"))

    def none(self):
        return "no packets in the time range. The captures run from %s to %s." % (self.show(self.first), self.show(self.last))


_CLOCK = re.compile(r"(?:(\d{4}-\d\d?-\d\d?)[T ]+)?(\d{1,2}):(\d\d)(?::(\d\d)(?:\.(\d{1,9}))?)?$")


def zone(s):
    """Time zone from --tz, or that of this machine (None would mean the same, but the page needs the offset)."""
    if not s:
        return None
    m = re.match(r"([+-])(\d\d?):?(\d\d)$", s)
    if s in ("Z", "UTC"):
        return datetime.timezone.utc
    if not m or int(m.group(2)) > 23 or int(m.group(3)) > 59:
        raise CaptureError("--tz must look like +09:00: %s" % s[:20])
    d = datetime.timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
    return datetime.timezone(-d if m.group(1) == "-" else d)


def offset(t, tz):
    """Minutes ahead of UTC at the time of the capture."""
    try:
        d = datetime.datetime.fromtimestamp(t // SEC, tz).astimezone(tz)
    except (ValueError, OverflowError, OSError):
        d = datetime.datetime.now(tz).astimezone(tz)
    return d.utcoffset().total_seconds() / 60


def load(specs, say, window=None):
    pts = []
    for lab, host, path in expand(specs):
        main, subs = Point(len(pts), lab, host, path), {}
        for rec in read_capture(path, main.about):
            if window and not window.has(rec[1]):
                continue
            o = decode(*rec)
            p = main
            if o.span is not None:                       # ERSPAN: each mirror session is its own capture point
                p = subs.get(o.span)
                if p is None:
                    p = subs[o.span] = Point(0, "%s span %s/%d" % (lab, o.span[0], o.span[1]), host, path)
            p.cut += o.cut
            if o.proto is not None:
                o.pt = p
                p.obs.append(o)
            else:
                main.lone += [(o.no, x) for x in user_notes(o)]
        got = [p for p in [main] + list(subs.values()) if p.obs]
        for p in got:
            p.about = main.about
            if subs:
                p.host = host or lab                     # one collector, one clock
            pts.append(p)
        if got:
            got[0].lone = main.lone
        elif window:
            window.skipped.append(path)
        else:
            say("  skipped (no readable packets): %s" % path)
    for i, p in enumerate(pts):
        p.i = i
    return pts


def user_notes(o):
    """Packet comments, except the metadata line that pktcap-uw writes on every packet."""
    return [x for x in o.note or () if not x.startswith("CAPPT ")]


def experts(s, note):
    """tshark repeats packet comments among its expert messages; keep only what tshark itself says."""
    for x in note or ():
        s = s.replace(re.sub(r"\s", " ", x), "")
    return ", ".join(x for x in (x.strip() for x in s.split(",")) if x and not x.startswith("CAPPT "))


def window_bytes(path, window):
    """The packets of the time range as a pcapng in memory, and their frame numbers in the original file."""
    ifs, out, nos = {}, [_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))], []
    for no, t, orig, data, link, *_ in read_capture(path):
        if window.has(t):
            if link not in ifs:
                ifs[link] = len(ifs)
                out.append(_block(1, struct.pack("<HHI", link, 0, 0) + _opts([(9, b"\x09")])))
            out.append(_block(6, struct.pack("<IIIII", ifs[link], t >> 32, t & 0xFFFFFFFF, len(data), orig) + data))
            nos.append(no)
    return b"".join(out), nos


def tshark_info(points, say, window=None):
    """Add tshark's Info column and expert notes. Fed through stdin because AppArmor may block tshark from opening the file."""
    exe = shutil.which("tshark")
    if not exe:
        return False
    ok, cache = False, {}
    for p in points:
        cmd = [exe, "-n", "-r", "-", "-T", "fields", "-E", "separator=/t", "-e", "frame.number",
               "-e", "_ws.col.protocol", "-e", "_ws.col.info", "-e", "_ws.expert.message"]
        if p.path not in cache:
            nos = None
            if window:
                raw, nos = window_bytes(p.path, window)
            else:
                with _open(p.path) as f:
                    raw = f.read()
            r = subprocess.run(cmd, input=raw, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            del raw
            info = cache[p.path] = {}
            if r.returncode and not r.stdout:
                say("  tshark could not read this point, details omitted: %s" % p.label)
                continue
            for line in r.stdout.decode("utf-8", "replace").splitlines():
                c = line.split("\t")
                if len(c) >= 3 and c[0].isdigit():
                    info[nos[int(c[0]) - 1] if nos else int(c[0])] = (no_query("%s  %s" % (c[1], c[2])), c[3] if len(c) > 3 else "")
        info = cache[p.path]
        for o in p.obs:
            if o.no in info:
                o.info, ex = info[o.no]
                o.expert = experts(ex, o.note)
                ok = True
    return ok


def no_query(s):
    """URL query strings can hold tokens, so keep them out of the report."""
    return re.sub(r"\?[^\s\"]+", "?…", s)


def summary(o):
    app = app_text(o.app)
    if app and o.proto == "UDP":
        return app
    if o.proto == "TCP":
        n = [x for b, x in ((SYN, "SYN"), (FIN, "FIN"), (RST, "RST"), (PSH, "PSH"), (ACK, "ACK")) if o.flags & b]
        s = " ".join(n)
        if app:
            return "%s  %s" % (s, app)
        m = re.match(rb"([A-Z]{3,8} \S+|HTTP/1\.\d \d{3}[^\r\n]*)", o.pay or b"") if o.plen else None
        if m:
            return "%s  %s" % (s, no_query(m.group(1).decode("latin-1"))[:60])
        return s + ("  %s" % cnt(o.plen, "byte") if o.plen else "")
    if o.proto == "ICMP":
        if o.itype in (0, 8):
            return "echo %s  seq %d" % ("request" if o.itype == 8 else "reply", o.seq)
        return "ICMP " + ICMP_ERR.get(o.itype, {}).get(o.icode, "type %s code %s" % (o.itype, o.icode))
    if o.proto == "ARP":
        if o.arp[2] == o.arp[4]:
            return "ARP announcement (GARP)  %s is at %s" % (o.arp[2], o.arp[1])
        return "ARP request  who has %s?" % o.arp[4] if o.itype == 1 else "ARP reply  %s is at %s" % (o.arp[2], o.arp[1])
    return "%s  %s" % (o.proto, cnt(o.plen, "byte"))


def relevance(g, finds):
    f_ = [x for x in finds if x["g"] == g.i]
    hi, mid = sum(x["sev"] == "high" for x in f_), sum(x["sev"] == "mid" for x in f_)
    pts = len({o.pt.i for j in g.js[:200] for o in j.obs})
    hops = max((sum(1 for x in j.path if x is not None and x >= 0) for j in g.js[:200]), default=0)
    plain = g.key[0] in ("ICMP", "TCP", "UDP")
    return (hi > 0 and plain, pts * 2 + hops + (4 if plain else 0) + min(mid, 2) * 2, len(g.js))


def pick(groups, cap):
    """Choose packets for the HTML. When there are too many, prefer problem packets and their neighbours."""
    out, left = {}, cap
    for n, g in enumerate(groups):
        quota = max(200, left // max(1, min(4, len(groups) - n)))
        if len(g.js) <= quota or len(g.js) <= left // 2:
            out[g.i] = list(g.js)
        else:
            keep = {i for i, j in enumerate(g.js) if any(user_notes(o) for o in j.obs)}
            quota = max(quota, len(keep) + quota // 2)
            keep.update(range(min(quota // 4, len(g.js))))
            for i, j in enumerate(g.js):
                if j.flags & {"lost", "noans", "err", "tlserr", "dnserr", "down", "rst", "retx"}:
                    keep.update(range(max(0, i - 15), min(len(g.js), i + 16)))
                if len(keep) > quota:
                    break
            out[g.i] = [g.js[i] for i in sorted(keep)]
        left = max(0, left - len(out[g.i]))
    for g in groups:                                     # spend what is left on the trimmed conversations, from the start
        if left and len(out[g.i]) < len(g.js):
            have = {id(j) for j in out[g.i]}
            more = [j for j in g.js if id(j) not in have][:left]
            left -= len(more)
            have.update(id(j) for j in more)
            out[g.i] = [j for j in g.js if id(j) in have]
    return out


def serialize(r, title, cap, used_tshark, tz=None):
    groups = sorted(r.groups, key=lambda g: relevance(g, r.findings), reverse=True)
    chosen = pick(groups, cap)
    base = min(p.t0 for p in r.points)
    us = lambda t: None if t is None else round((t - base) / 1000, 1)
    strs, sidx, paths, pidx = [], {}, [], {}

    def s(x):
        if x is None or x == "":
            return -1
        if x not in sidx:
            sidx[x] = len(strs)
            strs.append(x)
        return sidx[x]

    js, where, outg, notes = [], {}, [], []
    given = set(r.dev.names.values())
    for n, g in enumerate(groups):
        cs = {c.i: k for k, c in enumerate(g.convs)}
        first = len(js)
        for j in chosen[g.i]:
            where[id(j)] = len(js)
            pk = tuple(j.path)
            if pk not in pidx:
                pidx[pk] = len(paths)
                paths.append(j.path)
            obs = [[o.pt.i, o.no, round((o.t - j.t) / 1000, 1), s(o.smac), s(o.dmac), -1 if o.vlan is None else o.vlan, s(o.tun),
                    -1 if o.vni is None else o.vni, s(o.osrc), s(o.odst), s(o.src), -1 if o.sport is None else o.sport, s(o.dst),
                    -1 if o.dport is None else o.dport, -1 if o.ttl is None else o.ttl, -1 if o.ipid is None else o.ipid, o.len, o.rep,
                    [s(x) for x in o.note or ()]]
                   for o in j.obs]
            o = max(j.obs, key=lambda o: (o.info is not None, not o.tun))
            ex = next((x.expert for x in j.obs if x.expert), None)
            notes += [[n, len(js), o.pt.i, o.no, x] for o in j.obs for x in user_notes(o)]
            js.append([cs[j.conv.i], j.dir, us(j.t), int(j.conv.back_of is not None), " ".join(sorted(j.flags)),
                       -1 if j.lost is None else j.lost, s(summary(j.obs[0])), pidx[pk], obs, s(o.info), s(ex)])
        outg.append({
            "title": g.title, "proto": g.key[0], "n": len(g.js), "from": first, "to": len(js), "graph": g.graph,
            "convs": [["%s%s → %s%s" % (c.client[0], "" if c.client[1] is None else ":%s" % c.client[1], c.server[0],
                                        "" if c.server[1] is None or c.proto == "ICMP" else ":%s" % c.server[1]),
                       int(c.back_of is not None)] for c in g.convs[:3000]],
            "segs": g.segs[:60], "tcp": tcp_rows(g), "hist": hist(g, base, max(p.t1 for p in r.points)), "nat": nat_summary(g)})
    order = r.order = {g.i: n for n, g in enumerate(groups)}
    return {
        "title": title, "version": VERSION, "base": base / 1e6, "span": us(max(p.t1 for p in r.points)), "tshark": used_tshark,
        "tz": offset(base, tz),
        "points": [{"label": p.label, "host": p.host, "file": p.file, "n": len(p.obs), "off": round(p.off / 1e6, 3),
                    "clock": p.clock, "about": p.about, "t0": us(p.t0), "t1": us(p.t1), "cut": p.cut} for p in r.points],
        "devs": [{"name": d["name"], "kind": d["kind"], "ips": sorted(d["ips"]), "macs": sorted(d["macs"]), "host": d["host"],
                  "relay": d["relay"], "own": d["name"] in given} for d in r.dev.list],
        "groups": outg, "strs": strs, "paths": paths, "js": js, "notes": r.notes,
        "comments": notes + [[-1, -1, p.i, no, x] for p in r.points for no, x in p.lone],
        "finds": [{"sev": x["sev"], "kind": x["kind"], "title": x["title"], "detail": x["detail"], "t": us(x["t"]), "t2": us(x["t2"]),
                   "g": order.get(x["g"], -1), "js": [where[id(j)] for j in x["js"] if id(j) in where][:500]} for x in r.findings]}


def hist(g, base, end, n=240):
    """Packet counts per time slot for the timeline: [forward, return, problems]."""
    w = max(1, (end - base) / n)
    h = [[0, 0, 0] for _ in range(n)]
    for j in g.js:
        b = h[min(n - 1, max(0, int((j.t - base) / w)))]
        b[j.dir] += 1
        b[2] += bool(j.flags & {"lost", "noans", "err", "tlserr", "dnserr", "down"})
    return h


def nat_summary(g):
    """Address translations: [device, direction, which, before, after, count]."""
    c = collections.Counter()
    for j in g.js:
        at = None
        prev = None
        for x in j.path:
            if x is None:
                continue
            if x >= 0:
                at = x
                continue
            o = j.obs[-x - 1]
            if prev is not None and prev.proto != "ARP" and o.proto != "ARP":
                if prev.src != o.src:
                    c[(at, j.dir, "source", prev.src, o.src)] += 1
                if prev.dst != o.dst:
                    c[(at, j.dir, "destination", prev.dst, o.dst)] += 1
            prev = o
    return [list(k) + [n] for k, n in c.most_common(12)]


def text_report(r, groups, limit=8):
    base = min(p.t0 for p in r.points)
    out = ["", "Capture points"]
    for p in r.points:
        out.append("  %-28s %6d packets  clock skew %+.3f ms (%s)" % (p.label, len(p.obs), p.off / 1e6, p.clock))
    out += ["", "Findings (%d)" % len(r.findings)]
    for x in r.findings[:30]:
        at = "" if x["t"] is None else "  [at %.3f s]" % ((x["t"] - base) / 1e9)
        out.append("  [%s] %s%s" % (SEV[x["sev"]], x["title"], at))
        out.append("         %s" % x["detail"])
    if not r.findings:
        out.append("  No problems found in what was captured. Stretches that were not captured are unknown.")
    c = [(p.label, no, x) for p in r.points for no, x in p.lone]
    c += [(o.pt.label, o.no, x) for g in groups for j in g.js for o in j.obs for x in user_notes(o)]
    if c:
        out += ["", "Packet comments (%d)" % len(c)] + ["  %s frame %d: %s" % (a, no, " ".join(x.split())) for a, no, x in c[:30]]
    out += ["", "Conversations (top %d of %d)" % (min(limit, len(groups)), len(groups))]
    for g in groups[:limit]:
        out.append("  %s %s  %s" % (g.key[0], g.title, cnt(len(g.js), "packet")))
        for d, lab in enumerate(WAY):
            c = collections.Counter(tuple(j.path) for j in g.js if j.dir == d and not j.conv.back_of)
            if c:
                p = next(j for j in g.js if j.dir == d and tuple(j.path) == c.most_common(1)[0][0])
                seq = []
                for x in p.path:
                    if x is not None:
                        seq.append("[%s]" % r.dev.list[x]["name"] if x >= 0 else p.obs[-x - 1].pt.label + (
                            "(%s)" % " ".join(str(v) for v in (p.obs[-x - 1].tun, p.obs[-x - 1].vni) if v is not None) if p.obs[-x - 1].tun else ""))
                out.append("    %s: %s" % (lab, " > ".join(seq)))
        for at, d, what, a, b, n in nat_summary(g)[:4]:
            out.append("    NAT (%s): %s %s → %s  at %s" % (WAY[d], what, a, b, r.dev.list[at]["name"]))
    return "\n".join(out) + "\n"


def compare_data(good, bad, diffs, table, notes):
    """The comparison with groups turned into positions in the page."""
    at = lambda r, g: -1 if g is None else r.order[g.i]
    return {"diffs": [{"sev": d["sev"], "title": d["title"], "detail": d["detail"], "g": at(bad, d["bad"]), "h": at(good, d["good"])} for d in diffs],
            "pairs": [[at(good, a), at(bad, b), rows] for a, b, rows in table], "notes": notes}


def only(r, args):
    """Apply --ip and --port."""
    if not (args.ip or args.port):
        return r
    def want(g):
        return any((not args.ip or o.src in args.ip or o.dst in args.ip) and (not args.port or o.sport in args.port or o.dport in args.port)
                   for j in g.js for o in j.obs)
    r.groups = [g for g in r.groups if want(g)]
    ids = {g.i for g in r.groups}
    r.findings = [x for x in r.findings if x["g"] in ids]
    return r


def read_names(args):
    names = {}
    lines = []
    if args.names:
        with open(args.names, encoding="utf-8") as fh:
            lines = [x.split("#", 1)[0].strip() for x in fh]
    for x in lines:
        c = x.split(None, 1)
        if len(c) == 2:
            names[c[0].lower()] = c[1].strip()
    for x in args.name:
        k, _, v = x.partition("=")
        if not v:
            raise CaptureError("--name must look like IP_or_MAC=NAME: %s" % x)
        names[k.lower()] = v
    return names


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="pcap-path.py", formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Draw the network path of captured traffic and replay the packets on it, as one HTML file.",
        epilog="""examples:
  pcap-path.py capture.pcapng
  pcap-path.py esx1:vmnic1=a.pcapng esx2:vmnic1=b.pcapng esx2:vm1=c.pcapng -o out.html
  pcap-path.py bad.pcapng --good ok.pcapng    (what differs from when it worked)
  pcap-path.py bad.pcapng --extract problems.pcapng
  pcap-path.py big.pcapng --from 14:05 --to 14:10     (only these five minutes)
  pcap-path.py --serve 0.0.0.0:8080          (upload page for other people, see --serve)
  pcap-path.py ./pcaps/ --ip 10.20.0.11 --name 00:50:56:00:00:01=vna1 --name 10.30.0.21=client

With several files, the same packet is matched across capture points (clock skew is corrected).
Give files captured on the same host the same host name. Names such as esx1 or fw1 in a file name are picked up.
No packets are ever sent to the network. The HTML holds IP / MAC addresses and summaries, not payload data.""")
    ap.add_argument("files", nargs="*", metavar="[HOST:POINT=]FILE", help="pcap / pcapng (.gz accepted) or a directory")
    ap.add_argument("-o", "--out", default="pcap-path.html", help="HTML file to write (default %(default)s)")
    ap.add_argument("--ip", action="append", default=[], help="only traffic involving this IP, before or after NAT (repeatable)")
    ap.add_argument("--port", action="append", default=[], type=int, help="only traffic involving this port (repeatable)")
    ap.add_argument("--from", dest="start", metavar="TIME", help="analyze packets from this time on: 14:05, 14:05:30.5, \"2026-01-31 14:05\", or seconds from the start of the capture. Not applied to --good")
    ap.add_argument("--to", dest="stop", metavar="TIME", help="analyze packets up to this time")
    ap.add_argument("--tz", metavar="+HH:MM", help="time zone of --from and --to and of the times in the page (default: that of this machine)")
    ap.add_argument("--name", action="append", default=[], metavar="IP_or_MAC=NAME", help="name to show in the diagram; MACs given the same name become one device")
    ap.add_argument("--names", metavar="FILE", help="file of names, one \"IP_or_MAC NAME\" per line")
    ap.add_argument("--title", help="title of the HTML page")
    ap.add_argument("--good", action="append", default=[], metavar="[HOST:POINT=]FILE", help="capture of the same traffic while it worked (file or directory, repeatable); the page then shows what differs")
    ap.add_argument("--extract", metavar="FILE", help="also write a pcapng with only the original packets around the findings, commented for Wireshark. Holds payload data")
    ap.add_argument("--around", type=float, default=2, metavar="SEC", help="time kept before and after each finding for --extract (default %(default)s)")
    ap.add_argument("--anonymize", action="store_true", help="replace addresses and names, drop comments, URLs and tshark details. The key goes to OUT.key.txt; do not pass it on")
    ap.add_argument("--no-clock", action="store_true", help="do not correct clock skew")
    ap.add_argument("--no-tshark", action="store_true", help="do not use tshark even if it is installed")
    ap.add_argument("--max-packets", type=int, default=40000, help="maximum packets stored in the HTML (default %(default)s; the analysis always uses all)")
    w = ap.add_argument_group("upload page")
    w.add_argument("--serve", metavar="[ADDR:]PORT", help="run a web page where captures are uploaded and analyzed. ADDR defaults to 127.0.0.1; use 0.0.0.0 to accept other machines")
    w.add_argument("--password-file", metavar="FILE", help="ask for the password on the first line of FILE (any user name)")
    w.add_argument("--max-upload", type=int, default=500, metavar="MB", help="largest upload per analysis (default %(default)s)")
    w.add_argument("--keep", type=float, default=24, metavar="HOURS", help="delete results after this time (default %(default)s)")
    w.add_argument("--timeout", type=int, default=900, metavar="SEC", help="stop an analysis after this time (default %(default)s)")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args(argv)
    say = lambda m: print(m, file=sys.stderr)
    if args.serve:
        try:
            return serve(args, say)
        except (CaptureError, OSError) as e:
            say("error: %s" % e)
            return 2
    if os.environ.get("PCAP_PATH_CHILD"):
        limit_memory()
    if not args.files:
        ap.error("give at least one capture file, or --serve")
    try:
        if args.anonymize and args.extract:
            raise CaptureError("--extract writes original packets, so it cannot be combined with --anonymize.")
        check_outputs(args)
        names, anon = read_names(args), Anon() if args.anonymize else None
        tz = zone(args.tz)
        window = Window(args, args.files) if args.start or args.stop else None
        sets = [load(args.files, say, window)] + ([load(args.good, say)] if args.good else [])
        if window and not window.kept and window.all:
            raise CaptureError(window.none())
        for x in window.skipped if window else ():
            say("  skipped (no readable packets in the time range): %s" % x)
        if not all(sets):
            raise CaptureError("no readable packets%s." % ("" if not sets[0] else " in the good run"))
        if len(sets) == 2 and len(sets[0]) == len(sets[1]) == 1:       # one file each: the same point, whatever the files are called
            sets[1][0].label, sets[1][0].host = sets[0][0].label, sets[0][0].host
        runs = []
        for points in sets:
            use = anon.before(points, names) if anon else names
            r = only(analyze(points, use, clock=not args.no_clock), args)
            if window and not runs:
                r.notes.append(window.text())
                say(window.text())
            if not r.groups:
                raise CaptureError("no traffic matches the filter%s." % (" in the good run" if runs else ""))
            if anon:
                anon.after(points)
            r.tshark = False if args.no_tshark or anon else tshark_info(points, say, None if runs else window)
            runs.append(r)
        r, points = runs[0], sets[0]
        title = args.title or ", ".join(p.label for p in points[:3]) + (" +%d more" % (len(points) - 3) if len(points) > 3 else "")
        data = serialize(r, title, args.max_packets, r.tshark, tz)
        if len(runs) == 2:
            diffs = compare(runs[1], r)
            data["good"] = serialize(runs[1], title, args.max_packets, runs[1].tshark, tz)
            data["cmp"] = compare_data(runs[1], r, *diffs)
        if anon:
            keep, data = data["title"] if args.title else None, anon.walk(data)
            title = data["title"] = keep or data["title"]
        cut = extract(r, args.extract, int(args.around * SEC)) if args.extract else None
    except (CaptureError, OSError) as e:
        say("error: %s" % e)
        return 2
    except MemoryError:
        say("error: not enough memory for this capture. Give a time range (--from / --to), or cut it down first with editcap or a capture filter.")
        return 2
    blob = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c").replace("\u2028", "\\u2028")
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(UI_HTML.replace("@@TITLE@@", title.replace("&", "&amp;").replace("<", "&lt;")).replace("@@DATA@@", blob))
    groups = sorted(r.groups, key=lambda g: relevance(g, r.findings), reverse=True)
    text = ""
    if len(runs) == 2:
        text = "\nDifferences from the good run (%d)\n" % len(data["cmp"]["diffs"]) + "".join(
            "  [%s] %s\n         %s\n" % (SEV[x["sev"]], x["title"], x["detail"]) for x in data["cmp"]["diffs"][:30]) + "".join("  Note: %s\n" % x for x in data["cmp"]["notes"])
    text += text_report(r, groups)
    print(anon.text(text) if anon else text)
    if anon:
        fd = os.open(args.out + ".key.txt", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with open(fd, "w", encoding="utf-8") as fh:
            fh.write(anon.key())
    if cut:
        print("Wrote %s (%s around %s)" % (args.extract, cnt(cut[0], "packet"), cnt(cut[1], "finding")) if cut[1] else "No findings, so %s was not written." % args.extract)
    shown, total = len(data["js"]), sum(len(g.js) for g in r.groups)
    print("Wrote %s (%.1f MB)%s" % (args.out, os.path.getsize(args.out) / 1e6,
          "" if shown == total else ", holding %d of %d packets (change with --max-packets)" % (shown, total)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
