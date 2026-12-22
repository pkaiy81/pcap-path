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
