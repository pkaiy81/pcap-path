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
