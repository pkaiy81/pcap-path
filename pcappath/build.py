#!/usr/bin/env python3
"""Assemble src/ into the single file ../pcap-path.py."""
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def read(n):
    with open(os.path.join(HERE, "src", n), encoding="utf-8") as f:
        return f.read()


def build(out):
    ui, up = read("ui.html"), read("upload.html")
    for x in (ui, up):
        assert "'''" not in x and "\\" + "\n" not in x
    parts = ["#!/usr/bin/env python3\n# pcap-path.py - network path diagram and packet replay. Generated from pcappath/ (do not edit)\n",
             read("decode.py"), read("analyze.py"), read("tcp.py"), read("apps.py"), read("compare.py"), read("share.py"), "UI_HTML = r'''" + ui + "'''\n",
             "UPLOAD_HTML = r'''" + up + "'''\n", read("serve.py"), read("cli.py"),
             "\nif __name__ == \"__main__\":\n    sys.exit(main())\n"]
    with open(out, "w", encoding="utf-8") as f:
        f.write("\n".join(parts))
    os.chmod(out, 0o755)
    compile(read(out), out, "exec")                     # syntax check


if __name__ == "__main__":
    dst = os.path.join(os.path.dirname(HERE), "pcap-path.py")
    build(dst)
    print(dst, os.path.getsize(dst), "bytes")
