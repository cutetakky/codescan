#!/usr/bin/env python3
"""Environment set-up and self-test for codescan. Uses no internet connection.

Usage:  python setup_env.py

What it does:
    1. Checks that Python is version 3.8 or newer.
    2. Checks that the seven built-in modules codescan needs are present.
    3. Checks that codescan.py is in this folder.
    4. Runs a short self-test: scans one unsafe and one safe sample file.
    5. On Windows, creates codescan.bat so you can type:  codescan <folder>

Nothing is downloaded and nothing is installed from the internet.
"""
import importlib
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REQUIRED_MODULES = ["argparse", "ast", "html", "json", "os", "re", "sys"]
MIN_VERSION = (3, 8)

UNSAFE_SAMPLE = 'def f(cur, uid):\n    cur.execute("SELECT * FROM users WHERE id = " + uid)\n'
SAFE_SAMPLE = 'def f(cur, uid):\n    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))\n'


def step(number, text):
    print("[%d/5] %s" % (number, text))


def fail(message):
    print("\nSET-UP FAILED: " + message)
    sys.exit(1)


def main():
    step(1, "Checking Python version")
    version = "%d.%d.%d" % sys.version_info[:3]
    if sys.version_info < MIN_VERSION:
        fail("Python %s found, but 3.8 or newer is needed." % version)
    print("      Python %s - OK" % version)

    step(2, "Checking built-in modules")
    for name in REQUIRED_MODULES:
        try:
            importlib.import_module(name)
        except ImportError:
            fail("Built-in module '%s' is missing. Re-install Python." % name)
    print("      %s - OK" % ", ".join(REQUIRED_MODULES))

    step(3, "Checking program files")
    if not os.path.isfile(os.path.join(HERE, "codescan.py")):
        fail("codescan.py was not found in " + HERE)
    sys.path.insert(0, HERE)
    import codescan
    print("      codescan.py - OK")

    step(4, "Running self-test")
    with tempfile.TemporaryDirectory() as tmp:
        unsafe = os.path.join(tmp, "unsafe.py")
        safe = os.path.join(tmp, "safe.py")
        with open(unsafe, "w", encoding="utf-8") as fh:
            fh.write(UNSAFE_SAMPLE)
        with open(safe, "w", encoding="utf-8") as fh:
            fh.write(SAFE_SAMPLE)
        unsafe_findings, _ = codescan.scan_file(unsafe)
        safe_findings, _ = codescan.scan_file(safe)
    if not any(f["rule"] == "SQL001" for f in unsafe_findings):
        fail("Self-test: the unsafe sample was not detected.")
    if safe_findings:
        fail("Self-test: the safe sample raised a false alarm.")
    print("      unsafe sample detected, safe sample passed - OK")

    step(5, "Creating shortcut")
    if os.name == "nt":
        launcher = os.path.join(HERE, "codescan.bat")
        with open(launcher, "w", encoding="utf-8") as fh:
            fh.write('@echo off\r\n"%s" "%%~dp0codescan.py" %%*\r\n' % sys.executable)
        print("      created codescan.bat - you can now type:  codescan <folder>")
    else:
        print("      not needed on this system - run:  python3 codescan.py <folder>")

    print("\nEnvironment is ready. No internet connection was used.")
    print("Try it:  python codescan.py <file-or-folder> --html report.html")


if __name__ == "__main__":
    main()
