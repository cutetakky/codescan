# codescan

A small program that reads source code and points out common security
mistakes, such as SQL injection. It runs **fully offline**: it needs no
internet connection to set up, to scan, or to read the report.

## Files

| File | What it is |
| --- | --- |
| `codescan.py` | The program (one file, Python standard library only) |
| `setup.bat` | Environment set-up for Windows (double-click it) |
| `setup_env.py` | Environment check and self-test (Windows, macOS, Linux) |
| `benchmark.py` | The 36-case test used in the research paper |
| `guideline.pdf` | The research paper: features, theory, and test results |
| `HOW_TO_RUN.md` | Step-by-step guide to set up and run the program |
| `CODE_EXPLAINED.md` | How the code works inside, in easy English |
| `samples/` | Sample test files: vulnerable and safe code |
| `results/` | Real scan results for the sample files |
| `python-3.13.8-amd64.exe` | Python installer, used by `setup.bat` when Python is missing |

For step-by-step instructions, see [HOW_TO_RUN.md](HOW_TO_RUN.md).

## Set up

**Windows:** double-click `setup.bat`.

**macOS / Linux:** run `python3 setup_env.py`.

The set-up checks Python, runs a short self-test, and on Windows creates a
`codescan` shortcut. It downloads nothing.

### If Python is not installed and the computer has no internet

1. On any computer with internet, download the Windows installer for
   Python 3.8 or newer from python.org (a file named like
   `python-3.x.x-amd64.exe`).
2. Copy that file into this folder, next to `setup.bat`.
3. Run `setup.bat`. It installs Python from that file, with no internet.

## Use

```
python codescan.py C:\path\to\project
python codescan.py C:\path\to\project --html report.html
python codescan.py myfile.py --min MEDIUM
python codescan.py C:\path\to\project --json
```

To silence a false alarm, add the comment `codescan: ignore` to that line.

## What it checks

SQL injection, command injection, `eval`/`exec`, hardcoded passwords and
keys, cross-site scripting, unsafe data loading, weak hashing, disabled
certificate checks, and Python syntax and quality problems, in Python,
JavaScript, TypeScript, PHP, Java, C#, Go and Ruby.

See `guideline.pdf` for the full list of checks and the test results.

## Reproduce the test

```
python benchmark.py
```

## Important

A clean report means no known pattern was found. It does not prove the code
is safe. Use the tool alongside careful review.
