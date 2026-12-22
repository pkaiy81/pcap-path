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
