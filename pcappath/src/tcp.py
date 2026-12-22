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
