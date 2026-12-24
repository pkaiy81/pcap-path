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
