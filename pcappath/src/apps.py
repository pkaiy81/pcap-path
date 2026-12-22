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
