#!/usr/bin/env python3
"""pth-audit: list .pth files in site-packages that run code at interpreter start.

Python executes any line in a .pth file that starts with "import" every time
the interpreter starts, without the package being imported. Recent malicious
PyPI releases used this. This tool finds those lines and flags risky ones.
"""
import argparse
import json
import os
import site
import sys

RISKY = ("exec(", "eval(", "base64", "b64decode", "subprocess", "os.system",
         "urllib", "urlopen", "requests", "socket", "http.client", "compile(",
         "__import__", "marshal", "zlib", "codecs.decode", "popen", "ctypes",
         "environ", "getenv")
# Well-known lines from common tooling. Matching is by prefix, not a guarantee of safety.
KNOWN = ("import _distutils_hack", "import __editable__", "import _virtualenv",
         "import sys; exec(\"import _virtualenv", "import coverage", "import _pytest")


def default_dirs():
    dirs = []
    try:
        dirs += site.getsitepackages()
    except AttributeError:
        pass
    try:
        dirs.append(site.getusersitepackages())
    except AttributeError:
        pass
    return [d for d in dict.fromkeys(dirs) if os.path.isdir(d)]


def classify(line):
    low = line.lower()
    hits = [k for k in RISKY if k in low]
    if len(line) > 300:
        hits.append("long-line")
    if any(line.startswith(k) for k in KNOWN) and not hits:
        return "known", hits
    if hits:
        return "suspicious", hits
    return "review", hits


def scan_file(path):
    out = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for n, raw in enumerate(fh, 1):
                line = raw.rstrip("\n")
                if line.startswith(("import ", "import\t")):
                    level, hits = classify(line)
                    out.append({"file": path, "line": n, "level": level,
                                "reasons": hits, "code": line[:200]})
    except OSError as e:
        out.append({"file": path, "line": 0, "level": "error", "reasons": [str(e)], "code": ""})
    return out


def scan(dirs):
    findings = []
    for d in dirs:
        for name in sorted(os.listdir(d)):
            if name.endswith(".pth"):
                findings += scan_file(os.path.join(d, name))
    return findings


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("dirs", nargs="*", help="directories to scan (default: this interpreter's site-packages)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--all", action="store_true", help="also show known-benign lines")
    a = ap.parse_args(argv)
    dirs = a.dirs or default_dirs()
    res = scan(dirs)
    if not a.all:
        res = [r for r in res if r["level"] != "known"]
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        for r in res:
            print("[%s] %s:%d %s" % (r["level"].upper(), r["file"], r["line"], r["code"]))
            if r["reasons"]:
                print("    why: " + ", ".join(r["reasons"]))
        print("scanned %d dir(s), %d line(s) to look at" % (len(dirs), len(res)))
    return 1 if any(r["level"] == "suspicious" for r in res) else 0


if __name__ == "__main__":
    sys.exit(main())
