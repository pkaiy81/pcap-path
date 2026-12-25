#!/usr/bin/env python3
"""Send packet captures to a pcap-path server (pcap-path.py --serve), wait for the analysis and print the link to the result.

One file, Python standard library only: copy it to the machine that holds the captures.
"""
import argparse
import base64
import getpass
import glob
import http.client
import json
import os
import re
import shutil
import signal
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser

EXTS = (".pcap", ".pcapng", ".cap", ".pcap.gz", ".pcapng.gz", ".cap.gz")
MAGIC = (b"\x0a\x0d\x0d\x0a", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
CHUNK = 1 << 18
EXAMPLES = """examples:
  pcap-upload.py --server https://pcap.example.com capture.pcapng
  pcap-upload.py esx1:vmnic1=a.pcapng esx2:vmnic1=b.pcapng --title "Case 1234"
  pcap-upload.py captures/ --from 14:05 --to 14:10 --extract --save results/
  pcap-upload.py bad.pcapng --good ok.pcapng
  URL=$(pcap-upload.py -q capture.pcapng)          (only the link on standard output)

settings, from the environment or a .env file (lines of KEY=VALUE):
  PCAP_PATH_SERVER      same as --server
  PCAP_PATH_PASSWORD    same as --password
Options come first, then the environment, then the file given with --env-file, or else .env in the
current directory. If that has no settings and no server is given, .env next to this script is used.
If the server needs a password and none is set, you are asked.
"""


class Failed(Exception):
    pass


class Refused(Failed):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):                      # captures and password go only where the user said
        return None


def size(n):
    return "%d KB" % max(1, round(n / 1e3)) if n < 1e6 else "%.1f MB" % (n / 1e6)


def plain(s):
    """Names and comments inside a capture must not be able to control the terminal."""
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "", s)


class Screen:
    """Progress goes to standard error, on one line that is rewritten when it is a terminal."""

    def __init__(self, quiet):
        self.quiet, self.live, self.open, self.last, self.at = quiet, sys.stderr.isatty(), False, None, 0
        self.color = sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb"

    def step(self, text, key=None):
        """key: without a terminal, print again only when it changes."""
        if self.quiet:
            return
        if self.live:
            if (key or text) == self.last and time.time() - self.at < .1:
                return
            self.at = time.time()
            w = shutil.get_terminal_size().columns - 1
            sys.stderr.write("\r\x1b[K" + text[:w])
            self.open = True
        elif (key or text) != self.last:
            sys.stderr.write(text + "\n")
        self.last = key or text
        sys.stderr.flush()

    def end(self):
        if self.open:
            sys.stderr.write("\r\x1b[K")
            sys.stderr.flush()
            self.open = False

    def note(self, text):
        self.end()
        print(text, file=sys.stderr, flush=True)

    def paint(self, text, code):
        return "\x1b[%sm%s\x1b[0m" % (code, text) if self.color else text


class Server:
    def __init__(self, url, cacert=None, insecure=False):
        if "://" not in url:
            url = "http://" + url
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise Failed("not a server address: %s" % url)
        if u.username is not None or u.password is not None:
            raise Failed("do not put the password in the address. Use --password-file or PCAP_PATH_PASSWORD.")
        self.url = "%s://%s%s/" % (u.scheme, u.netloc, u.path.rstrip("/"))
        self.exposed = u.scheme == "http" and u.hostname not in ("localhost", "127.0.0.1", "::1")
        self.auth, self.limit, self.keep = {}, None, None
        try:
            ctx = ssl.create_default_context(cafile=cacert)
        except (OSError, ssl.SSLError) as e:
            raise Failed("cannot read the CA certificate %s: %s" % (cacert, e))
        if insecure:
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        self.opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))

    def __call__(self, method, path, body=None, length=None):
        head = dict(self.auth, **{"X-Pcap-Path": "1", "User-Agent": "pcap-upload"})
        if length is not None:
            head.update({"Content-Length": str(length), "Content-Type": "application/octet-stream"})
        try:
            with self.opener.open(urllib.request.Request(self.url + path, body, head, method=method), timeout=120) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            data = e.read(10000)
            if e.code in (301, 302, 303, 307, 308):
                raise Refused(e.code, "the server sends you to %s. Give that address with --server." % plain(e.headers.get("Location", "another address")))
            try:
                text = json.loads(data.decode())["error"]
            except (ValueError, KeyError, TypeError):    # not from pcap-path itself but from something in front of it
                text = "HTTP %d %s" % (e.code, e.reason)
                if e.code == 413:
                    text += ". A proxy in front of the server limits the upload size (nginx: client_max_body_size)"
            raise Refused(e.code, plain(str(text)))
        except urllib.error.URLError as e:
            hint = ""
            if isinstance(e.reason, ssl.SSLCertVerificationError):
                hint = "\n       For a certificate of your own CA, give it with --cacert FILE."
            elif isinstance(e.reason, ssl.SSLError):
                hint = "\n       Does the server speak HTTPS? pcap-path itself only speaks HTTP."
            raise Failed("cannot reach %s: %s%s" % (self.url, e.reason, hint))
        except (OSError, ValueError) as e:
            raise Failed("the connection to %s was lost: %s" % (self.url, e or type(e).__name__))
        except http.client.HTTPException as e:
            raise Failed("%s did not answer as a web server (%s)" % (self.url, type(e).__name__))

    def json(self, *a, **kw):
        try:
            return json.loads(self(*a, **kw).decode())
        except ValueError:
            raise Failed("unexpected answer from %s. Is it a pcap-path server?" % self.url)

    def hello(self, password):
        """Check address, password and limits before anything is sent."""
        try:
            page = self("GET", "")
        except Refused as e:
            if e.code != 401:
                raise
            pw = password()
            self.auth = {"Authorization": "Basic " + base64.b64encode(b"upload:" + pw.encode()).decode()}
            try:
                page = self("GET", "")
            except Refused as e:
                raise Failed("wrong password") if e.code == 401 else e
        m = re.search(r"const LIMIT=(\d+),KEEP=([\d.]+)", page.decode("utf-8", "replace"))
        if not m:
            raise Failed("%s is not a pcap-path server" % self.url)
        self.limit, self.keep = int(m.group(1)), float(m.group(2))


def reachable(server, job):
    """The address of this machine for others, when the server was given as localhost. None if it does not answer there."""
    u = urllib.parse.urlsplit(server.url)
    if u.hostname not in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        return None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))                  # sends nothing, only picks the outgoing interface
            ip = s.getsockname()[0]
        url = "%s://%s%s%s" % (u.scheme, ip, ":%d" % u.port if u.port else "", u.path)
        req = urllib.request.Request(url + "job/" + job, headers=server.auth)
        with server.opener.open(req, timeout=3) as r:    # the same server, not only something on that port
            return url if json.loads(r.read().decode()).get("state") == "done" else None
    except (OSError, ValueError, AttributeError, http.client.HTTPException):
        return None


class Capture:
    def __init__(self, path, host="", point="", good=False):
        self.path, self.host, self.point, self.good = path, host, point, good
        self.name = os.path.basename(path)
        try:
            self.size = os.path.getsize(path)
            with open(path, "rb") as f:
                head = f.read(4)
        except OSError as e:
            raise Failed("cannot read %s: %s" % (path, e.strerror))
        if head not in MAGIC and head[:2] != b"\x1f\x8b":
            raise Failed("not a pcap / pcapng file: %s" % path)

    def label(self):
        return ":".join(x for x in (self.host, self.point) if x)


def find(specs, good=False):
    """[HOST:POINT=]FILE or a directory, as in pcap-path.py."""
    out = []
    for s in specs:
        if os.path.isdir(s):
            got = [p for p in sorted(glob.glob(os.path.join(s, "**", "*"), recursive=True)) if p.lower().endswith(EXTS) and os.path.isfile(p)]
            if not got:
                raise Failed("no captures in %s" % s)
            out += [Capture(p, good=good) for p in got]
        elif os.path.exists(s) or "=" not in s:
            out.append(Capture(s, good=good))
        else:
            lab, path = s.split("=", 1)
            host, _, point = lab.rpartition(":")
            out.append(Capture(path, host, point, good))
    return out


def tell_apart(caps):
    """Files of the same name from different directories get the directory into the name."""
    for good in (False, True):
        names = [c.name for c in caps if c.good == good]
        for c in caps:
            if c.good == good and names.count(c.name) > 1:
                c.name = "%s-%s" % (os.path.basename(os.path.dirname(os.path.abspath(c.path))), c.name)


def zone(t):
    m = time.localtime(t).tm_gmtoff // 60
    return "%s%02d:%02d" % ("-" if m < 0 else "+", abs(m) // 60, abs(m) % 60)


def upload(server, job, caps, screen):
    total, sent, t0, files = sum(c.size for c in caps), 0, time.time(), []

    def body(c):
        nonlocal sent
        left = c.size                                    # a capture that is still growing is sent up to here
        with open(c.path, "rb") as f:
            while left:
                b = f.read(min(CHUNK, left))
                if not b:
                    raise Failed("%s became shorter while it was read" % c.path)
                yield b
                left -= len(b)
                sent += len(b)
                share, rate = sent / total, sent / max(time.time() - t0, .001)
                screen.step("Uploading  [%s] %3d%%  %s of %s  %s/s  %s" % (("#" * int(share * 24)).ljust(24, "."), share * 100, size(sent), size(total), size(rate), c.name),
                            key="Uploading  %s (%s)" % (c.name, size(c.size)))
    for c in caps:
        r = server.json("POST", "job/%s/file?name=%s" % (job, urllib.parse.quote(c.name)), body(c), length=c.size)
        files.append({"n": r["n"], "host": c.host, "point": c.point, "good": c.good})
    screen.end()
    return files, time.time() - t0


def wait(server, job, screen):
    t0, ms, lost = time.time(), .3, 0
    while True:
        try:
            s, lost = server.json("GET", "job/" + job), 0
        except Refused as e:
            if e.code < 500:
                raise
            s, lost = None, lost + 1
        except Failed:
            s, lost = None, lost + 1
        if lost > 5:
            raise Failed("the server stopped answering. The analysis may still be running.")
        if s:
            if s["state"] in ("done", "failed"):
                screen.end()
                return s, time.time() - t0
            n = s.get("ahead") if s["state"] == "waiting" else 0
            text = "Waiting: %d %s ahead of yours" % (n, "analysis" if n == 1 else "analyses") if n else "Analyzing"
            screen.step("%s  %d s" % (text, time.time() - t0), key=text)
        time.sleep(ms)
        ms = min(2, ms * 1.3)


def save(server, folder, stem, links):
    os.makedirs(folder, exist_ok=True)
    out = []
    for kind, path in links:
        data, base, n = server("GET", path), stem + {"html": ".html", "pcapng": "-problems.pcapng", "key": "-key.txt"}[kind], 1
        a, dot, b = base.rpartition(".")
        while True:                                      # never overwrite
            p = os.path.join(folder, base if n == 1 else "%s-%d%s%s" % (a, n, dot, b))
            try:
                with open(p, "xb") as f:
                    f.write(data)
                break
            except FileExistsError:
                n += 1
        out.append(p)
    return out


def read_env(path):
    """Our own settings from a .env file; everything else in it is left alone."""
    out = {}
    try:
        with open(path, encoding="utf-8-sig") as f:
            lines = f.read().splitlines()
    except (OSError, ValueError) as e:
        raise Failed("cannot read %s: %s" % (path, getattr(e, "strerror", None) or e))
    for x in lines:
        m = re.match(r"\s*(?:export\s+)?(PCAP_PATH_(?:SERVER|PASSWORD))\s*=\s*(.*?)\s*$", x)
        if m:
            v = m.group(2)
            q = re.match(r"""(["'])(.*)\1(?:\s+#.*)?$""", v)
            out[m.group(1)] = q.group(2) if q else re.sub(r"(^|\s+)#.*", "", v)
    return out


def settings(a):
    env = {}
    if a.env_file:
        env = read_env(a.env_file)
    elif os.path.isfile(".env"):
        env = read_env(".env")
    shared = os.path.join(os.path.dirname(os.path.realpath(__file__)), ".env")
    if not (a.env_file or env or a.server or os.environ.get("PCAP_PATH_SERVER")) and os.path.isfile(shared):
        env = read_env(shared)                           # its password is meant for its own server only
    env.update({k: v for k, v in os.environ.items() if k.startswith("PCAP_PATH_") and v})
    a.server = a.server or env.get("PCAP_PATH_SERVER")
    if a.password is None and not a.password_file:
        a.password = env.get("PCAP_PATH_PASSWORD") or None
    if not a.server:
        raise Failed("no server given. Use --server URL, or set PCAP_PATH_SERVER in the environment or a .env file.")


def arguments(argv):
    ap = argparse.ArgumentParser(prog="pcap-upload.py", description="Send packet captures to a pcap-path server and print the link to the result.",
                                 epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+", metavar="[HOST:POINT=]FILE", help="pcap / pcapng (.gz accepted) or a directory")
    g = ap.add_argument_group("server")
    g.add_argument("--server", metavar="URL", help="address of the upload page, such as https://pcap.example.com")
    p = g.add_mutually_exclusive_group()
    p.add_argument("--password", help="password of the server. Other users of this machine can see it in the process list; a file is safer")
    p.add_argument("--password-file", metavar="FILE", help="read the password from the first line of FILE")
    g.add_argument("--env-file", metavar="FILE", help="read the settings from FILE (default: .env in the current directory, or else next to this script)")
    g.add_argument("--cacert", metavar="FILE", help="CA certificate (PEM) to trust for https")
    g.add_argument("--insecure", action="store_true", help="do not check the certificate of the server (tests only)")
    g = ap.add_argument_group("analysis (same meaning as in pcap-path.py)")
    g.add_argument("--good", action="append", default=[], metavar="[HOST:POINT=]FILE", help="capture taken while it worked (repeatable)")
    g.add_argument("--ip", action="append", default=[], help="only traffic involving this IP (repeatable)")
    g.add_argument("--port", action="append", default=[], help="only traffic involving this port (repeatable)")
    g.add_argument("--from", dest="start", metavar="TIME", help="from this time on: 14:05, \"2026-01-31 14:05\", or seconds from the start. The whole file is still sent")
    g.add_argument("--to", dest="stop", metavar="TIME", help="up to this time")
    g.add_argument("--tz", metavar="+HH:MM", help="time zone of the times (default: that of this machine)")
    g.add_argument("--name", action="append", default=[], metavar="IP_or_MAC=NAME", help="name to show in the diagram (repeatable)")
    g.add_argument("--names", metavar="FILE", help="file of names, one \"IP_or_MAC NAME\" per line")
    g.add_argument("--title", default="", help="title of the result")
    g.add_argument("--extract", action="store_true", help="also make a pcapng of the packets around the problems (holds payload)")
    g.add_argument("--around", metavar="SEC", help="time kept before and after each problem for --extract (default 2)")
    g.add_argument("--anonymize", action="store_true", help="replace addresses and names in the result. The server still gets the original capture")
    g.add_argument("--no-clock", action="store_true", help="do not correct clock skew")
    g.add_argument("--max-packets", metavar="N", help="maximum packets stored in the result (default 40000)")
    g = ap.add_argument_group("output")
    g.add_argument("--save", metavar="DIR", help="also download the result into DIR (existing files are kept)")
    g.add_argument("--open", action="store_true", help="open the result in the browser")
    g.add_argument("--full", action="store_true", help="print the path of each conversation too")
    g.add_argument("-q", "--quiet", action="store_true", help="print only the link")
    a = ap.parse_args(argv)
    if a.anonymize and a.extract:
        ap.error("--anonymize and --extract cannot be combined")
    for x in a.name:
        if not x.partition("=")[2]:
            ap.error("--name must look like IP_or_MAC=NAME: %s" % x)
    return a


def first_line(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.readline().strip()
    except (OSError, ValueError) as e:
        raise Failed("cannot read %s: %s" % (path, getattr(e, "strerror", None) or e))


def run(a, screen):
    caps = find(a.files) + find(a.good, True)
    tell_apart(caps)
    names = ""
    if a.names:
        try:
            with open(a.names, encoding="utf-8") as f:
                names = f.read().rstrip("\n") + "\n"
        except (OSError, ValueError) as e:
            raise Failed("cannot read %s: %s" % (a.names, getattr(e, "strerror", None) or e))
    names += "".join(x.replace("=", " ", 1) + "\n" for x in a.name)

    def password():
        if a.password_file:
            return first_line(a.password_file)
        if a.password is not None:
            return a.password
        if not sys.stdin.isatty():
            raise Failed("the server asks for a password. Use --password-file, or set PCAP_PATH_PASSWORD in the environment or a .env file.")
        screen.end()
        return getpass.getpass("Password for %s: " % server.url)

    server = Server(a.server, a.cacert, a.insecure)
    if server.exposed:
        screen.note("Warning: plain HTTP. The password and the captures can be read on the way; use https:// outside a trusted network.")
    if a.insecure:
        screen.note("Warning: the certificate of the server is not checked.")
    server.hello(password)
    total = sum(c.size for c in caps)
    if total > server.limit:
        raise Failed("too large: %s in total, the server accepts %s. Compress the files with gzip, or split them (editcap -A / -B)." % (size(total), size(server.limit)))
    if not a.quiet:
        print("Server    %s" % server.url)
        for i, c in enumerate(caps):
            print("%-9s %s  %s%s%s" % ("" if i else "Captures", plain(c.path), size(c.size), "  as " + c.label() if c.label() else "", "  (good run)" if c.good else ""))
        sys.stdout.flush()

    job, state = server.json("POST", "job", b"")["id"], "upload"
    if not re.match(r"[\w-]{8,64}$", str(job)):
        raise Failed("unexpected answer from %s" % server.url)
    link = server.url + "r/" + job
    try:
        files, spent = upload(server, job, caps, screen)
        q = {"files": files, "ip": " ".join(a.ip), "port": " ".join(a.port), "from": a.start, "to": a.stop, "tz": a.tz or zone(os.path.getmtime(caps[0].path)),
             "around": a.around if a.extract else "", "max-packets": a.max_packets, "names": names, "title": a.title,
             "clock": not a.no_clock, "extract": a.extract, "anonymize": a.anonymize}
        body = json.dumps(q).encode()
        server("POST", "job/%s/run" % job, body, length=len(body))
        state = "run"
        s, took = wait(server, job, screen)
        state = "end"
        if s["state"] == "failed":
            raise Failed(re.sub(r"^error: ", "", plain(s["text"]).strip()))
    except BaseException as e:
        screen.end()
        if state == "run":                               # it goes on without us
            screen.note("The result will be at %s" % link)
        else:
            try:
                server("DELETE", "job/" + job)
            except Failed:
                pass
        if state == "upload" and type(e) is Failed and server.url in str(e):
            raise Failed("%s\n       The server or a proxy closed it during the upload: check free disk space and the upload limit of the proxy." % e)
        raise

    base = reachable(server, job) or server.url
    link = base + "r/" + job
    links = [("html", "Download", "r/%s?download" % job)]
    if "pcapng" in s["extras"]:
        links.append(("pcapng", "Problem packets", "r/%s?pcapng" % job))
    if "key" in s["extras"]:
        links.append(("key", "Name key (private)", "r/%s?key" % job))
    if a.quiet:
        print(link)
    else:
        print("Done      uploaded %s in %.1f s, analyzed in %.1f s" % (size(total), spent, took))
        text = plain(s["text"]).strip("\n")
        if not a.full:
            text = text.split("\nConversations (")[0].rstrip()
        for word, code in (("HIGH", "1;31"), ("WARN", "33")):
            text = re.sub(r"(?m)^(  )\[%s\]" % word, lambda m: m.group(1) + screen.paint("[%s]" % word, code), text)
        print("\n%s\n" % text)
        for _, what, path in links:
            print("%-20s%s" % (what, base + path))
        print("%-20s%s, or until the server restarts" % ("Available until", time.strftime("%Y-%m-%d %H:%M", time.localtime(time.time() + server.keep * 3600))))
        print("Anyone who has the link%s can open the result." % (" and the password" if server.auth else ""))
        if urllib.parse.urlsplit(base).hostname in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
            print("The link works on this machine only. For others, give the server by its own address.")
        print("\nOpen in a browser:  %s" % screen.paint(link, "1;4"))
    sys.stdout.flush()
    if a.save:
        stem = re.sub(r"[^\w.+() -]", "_", a.title).strip(" .-")[:80] or re.sub(r"(?i)\.(pcapng|pcap|cap)(\.gz)?$", "", caps[0].name)
        try:
            for p in save(server, a.save, stem, [(k, path) for k, _, path in links]):
                if not a.quiet:
                    print("%-20s%s" % ("Saved", p))
        except OSError as e:
            raise Failed("cannot save into %s: %s" % (a.save, e.strerror))
    if a.open and not webbrowser.open(link):
        screen.note("No browser could be opened here.")


def main(argv=None):
    for f in (sys.stdout, sys.stderr):                   # a terminal that cannot show an arrow is no reason to stop
        if hasattr(f, "reconfigure"):
            f.reconfigure(errors="replace")
    a = arguments(argv)
    screen = Screen(a.quiet)
    try:
        settings(a)
        run(a, screen)
    except Failed as e:
        screen.note("error: %s" % e)
        return 1
    except KeyboardInterrupt:
        screen.note("Stopped.")
        return 130
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 1
    return 0


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    sys.exit(main())
