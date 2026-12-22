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
