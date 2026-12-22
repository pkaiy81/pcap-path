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
