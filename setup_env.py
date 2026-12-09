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
import importlib  # loads a module by its name, to test that it exists
import os         # works with files and folders
import sys        # gives the Python version and lets the program stop
import tempfile   # makes a temporary folder that is deleted afterwards

# The folder this file is in. codescan.py must be in the same folder.
HERE = os.path.dirname(os.path.abspath(__file__))
# The built-in Python modules that codescan.py uses.
REQUIRED_MODULES = ["argparse", "ast", "html", "json", "os", "re", "sys"]
# The oldest Python version that works.
MIN_VERSION = (3, 8)

# Two tiny test programs for the self-test.
# The unsafe one glues user text into a database query (SQL injection).
UNSAFE_SAMPLE = 'def f(cur, uid):\n    cur.execute("SELECT * FROM users WHERE id = " + uid)\n'
# The safe one uses a "?" blank and passes the value separately.
SAFE_SAMPLE = 'def f(cur, uid):\n    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))\n'


def step(number, text):
    # Print a progress line such as:  [2/5] Checking built-in modules
    print("[%d/5] %s" % (number, text))


def fail(message):
    # Print the reason and stop. Exit code 1 tells the caller it failed.
    print("\nSET-UP FAILED: " + message)
    sys.exit(1)


def main():
    # --- Step 1: is Python new enough? ---
    step(1, "Checking Python version")
    version = "%d.%d.%d" % sys.version_info[:3]
    if sys.version_info < MIN_VERSION:
        fail("Python %s found, but 3.8 or newer is needed." % version)
    print("      Python %s - OK" % version)

    # --- Step 2: are all needed built-in modules there? ---
    step(2, "Checking built-in modules")
    for name in REQUIRED_MODULES:
        try:
            importlib.import_module(name)
        except ImportError:
            fail("Built-in module '%s' is missing. Re-install Python." % name)
    print("      %s - OK" % ", ".join(REQUIRED_MODULES))

    # --- Step 3: is codescan.py here, and does it load? ---
    step(3, "Checking program files")
    if not os.path.isfile(os.path.join(HERE, "codescan.py")):
        fail("codescan.py was not found in " + HERE)
    # Tell Python to look in this folder, then load codescan.py.
    sys.path.insert(0, HERE)
    import codescan
    print("      codescan.py - OK")

    # --- Step 4: does the scanner really work on this computer? ---
    step(4, "Running self-test")
    # Write the two samples into a temporary folder and scan them.
    # The folder is removed automatically when the "with" block ends.
    with tempfile.TemporaryDirectory() as tmp:
        unsafe = os.path.join(tmp, "unsafe.py")
        safe = os.path.join(tmp, "safe.py")
        with open(unsafe, "w", encoding="utf-8") as fh:
            fh.write(UNSAFE_SAMPLE)
        with open(safe, "w", encoding="utf-8") as fh:
            fh.write(SAFE_SAMPLE)
        unsafe_findings, _ = codescan.scan_file(unsafe)
        safe_findings, _ = codescan.scan_file(safe)
    # The unsafe sample must be reported as SQL injection (rule SQL001)...
    if not any(f["rule"] == "SQL001" for f in unsafe_findings):
        fail("Self-test: the unsafe sample was not detected.")
    # ...and the safe sample must give no findings at all.
    if safe_findings:
        fail("Self-test: the safe sample raised a false alarm.")
    print("      unsafe sample detected, safe sample passed - OK")

    # --- Step 5: make a shortcut (Windows only) ---
    step(5, "Creating shortcut")
    if os.name == "nt":  # "nt" means Windows
        # codescan.bat runs codescan.py with the Python that ran this set-up.
        # "%~dp0" is the folder of the .bat file; "%*" passes on all arguments.
        launcher = os.path.join(HERE, "codescan.bat")
        with open(launcher, "w", encoding="utf-8") as fh:
            fh.write('@echo off\r\n"%s" "%%~dp0codescan.py" %%*\r\n' % sys.executable)
        print("      created codescan.bat - you can now type:  codescan <folder>")
    else:
        print("      not needed on this system - run:  python3 codescan.py <folder>")

    print("\nEnvironment is ready. No internet connection was used.")
    print("Try it:  python codescan.py <file-or-folder> --html report.html")


# Run main() only when this file is started directly.
if __name__ == "__main__":
    main()
