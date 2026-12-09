# How to run codescan

Everything here works with no internet connection.

## 1. Get the folder onto the computer

Copy the whole project folder to the computer (USB stick, network share, or
a ZIP downloaded earlier). Keep all files together in one folder.

## 2. Set up (once)

### Windows 10 / 11

1. Open the project folder.
2. Double-click `setup.bat`.
3. If Python is not installed yet, `setup.bat` installs it from the bundled
   `python-3.13.8-amd64.exe`. When it says Python is installed, close the
   window and double-click `setup.bat` a second time.
4. Set-up is finished when you see:

   ```
   [1/5] Checking Python version
   [2/5] Checking built-in modules
   [3/5] Checking program files
   [4/5] Running self-test
   [5/5] Creating shortcut

   Environment is ready. No internet connection was used.
   ```

### macOS / Linux

```
python3 setup_env.py
```

## 3. Scan code

Open a Command Prompt in the project folder (type `cmd` in the folder's
address bar and press Enter), then run:

| What you want | Command |
| --- | --- |
| Scan a folder | `python codescan.py C:\path\to\project` |
| Scan one file | `python codescan.py myfile.py` |
| Also write an HTML report | `python codescan.py C:\path\to\project --html report.html` |
| Show only serious findings | `python codescan.py C:\path\to\project --min HIGH` |
| Output as JSON | `python codescan.py C:\path\to\project --json` |

If `python` is not recognised, use `py -3` in its place, or use the
`codescan` shortcut that set-up created: `codescan C:\path\to\project`.

Severity levels, from most to least serious: `HIGH`, `MEDIUM`, `LOW`, `INFO`.

The program exits with code `1` when at least one `HIGH` finding is shown,
and `0` otherwise.

To silence a false alarm, add the comment `codescan: ignore` to that line.

## 4. Try it on the sample files

The `samples` folder holds small test files:

| Folder | Contents |
| --- | --- |
| `samples/vulnerable` | Python, JavaScript, PHP and Java files with deliberate security mistakes |
| `samples/safe` | The same tasks written the safe way |

Run:

```
python codescan.py samples\vulnerable --html results\vulnerable_report.html
python codescan.py samples\safe --html results\safe_report.html
python benchmark.py
```

## 5. Sample results

The `results` folder holds the real output of the commands above:

| File | What it is |
| --- | --- |
| `results/vulnerable_scan.txt` | Console output for `samples/vulnerable` |
| `results/vulnerable_scan.json` | The same findings as JSON (`--json`) |
| `results/vulnerable_report.html` | The HTML report (open it in any browser) |
| `results/safe_scan.txt` | Console output for `samples/safe` |
| `results/safe_report.html` | The HTML report for `samples/safe` |
| `results/benchmark.txt` | Output of `python benchmark.py` (36 test cases) |

Summary:

| Scan | Files | Lines | HIGH | MEDIUM | LOW | INFO |
| --- | --- | --- | --- | --- | --- | --- |
| `samples/vulnerable` | 4 | 102 | 12 | 6 | 5 | 0 |
| `samples/safe` | 3 | 63 | 0 | 0 | 0 | 0 |

Example of the console output:

```
samples/vulnerable\app.py
  line 10   [HIGH  ] SEC001  Hardcoded secret - load it from an environment variable or config file
            > DB_PASSWORD = "SuperSecret123"
  line 14   [HIGH  ] SQL001  SQL query built from variables - pass values as parameters instead
            > cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
```

### One mistake the scanner misses

`samples/vulnerable/Login.java` line 8 builds a SQL query by string
concatenation, but it is not reported. The SQL text contains a single quote
(`name = '`), and the pattern-matching rule used for non-Python languages
stops at that quote. The same mistake in `app.py` is caught, because Python
files are checked with the syntax tree. This is a known limit of the tool:
a clean report does not prove the code is safe.

## Problems

| Problem | Fix |
| --- | --- |
| `python` is not recognised | Close the window, open a new one, and try again; or use `py -3` |
| The Python installer reports an error | Run `python-3.13.8-amd64.exe` by hand, tick "Add python.exe to PATH", then run `setup.bat` again |
| `Not found: ...` | Check the path to the file or folder you want to scan |
