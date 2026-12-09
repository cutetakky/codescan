# The code, explained in easy English

This page explains how the program works inside, file by file. You do not
need to be a programmer to follow it.

- For how to **run** the program, read [HOW_TO_RUN.md](HOW_TO_RUN.md).
- For the **ideas and test results**, read `guideline.pdf`.
- The code files also have comments on the lines themselves. This page gives
  the big picture; the comments give the detail.

Note: `guideline.pdf` says `codescan.py` is 296 lines. That was counted
before the explaining comments were added. The working code is the same;
with comments the file is now longer.

## The files

| File | Job |
| --- | --- |
| `codescan.py` | The scanner. This is the whole program. |
| `setup.bat` | Windows set-up. Installs Python if it is missing, then runs `setup_env.py`. |
| `setup_env.py` | Checks the computer is ready and runs a small self-test. |
| `benchmark.py` | Measures how good the scanner is, using 36 small test files. |

## Words used on this page

| Word | Meaning |
| --- | --- |
| Source code | The text a programmer writes to make a program |
| Finding | One problem the scanner reports |
| Rule | One kind of problem the scanner looks for. Each has a short id, such as `SQL001` |
| Severity | How serious a finding is: `HIGH`, `MEDIUM`, `LOW` or `INFO` |
| Pattern (regular expression) | A way to describe a piece of text to search for |
| Syntax tree | A structure that shows how the parts of a program fit together |
| Function | A named block of code that does one job |
| SQL | The language programs use to talk to databases |

---

## 1. `codescan.py` - the scanner

### What happens when you run it

When you type `python codescan.py myproject --html report.html`, the
program does these steps in order:

1. **Read your command.** `main()` works out which folder to scan and
   which options you chose.
2. **Make a list of files.** `collect()` walks through the folder and
   keeps every file with a known ending (`.py`, `.js`, `.php`, ...).
3. **Check each file.** `scan_file()` reads one file and returns a list of
   findings.
4. **Filter.** Findings below the level you asked for (`--min`) are dropped.
5. **Report.** The findings are printed as text or JSON, and `write_html()`
   writes the web-page report if you asked for one.
6. **Finish.** The program ends with code `1` if there is a `HIGH` finding,
   and `0` if there is none.

### The settings at the top

| Name | What it holds |
| --- | --- |
| `SQL_KW` | A pattern that finds SQL command words: SELECT, INSERT INTO, UPDATE, DELETE FROM, DROP TABLE |
| `SKIP_DIRS` | Folders the scanner never enters, such as `.git` and `node_modules` |
| `SEVERITIES` | The four levels, most serious first |
| `CODE_EXTS` | The file endings the scanner understands |
| `LONG_FUNCTION` | 60. A Python function longer than this gets a note |

### Two ways of checking a file

The scanner checks files in two different ways.

**Way 1: pattern search (all languages).** The scanner looks at the file
one line at a time and tests each line against a list of patterns called
`REGEX_RULES`. This is like using "Find" in a text editor, but with
smarter search terms.

**Way 2: deep reading (Python only).** Python can turn Python code into a
syntax tree. The scanner walks through this tree and looks at each
instruction. This is more exact, because the scanner knows what each piece
of code *is*. For example, it knows the difference between real code and a
comment.

Why is deep reading only for Python? Python comes with a reader for its
own language. Readers for other languages would have to be downloaded, and
the program must work with no internet.

### How to read one pattern rule

Each entry in `REGEX_RULES` has five parts. Here is one:

```python
("XSS002", "MEDIUM", {".php"},
 re.compile(r"\b(echo|print)\b[^;\n]*\$_(GET|POST|REQUEST|COOKIE)"),
 "User input echoed without escaping - possible XSS, use htmlspecialchars()"),
```

| Part | Value | Meaning |
| --- | --- | --- |
| Rule id | `XSS002` | The short name shown in the report |
| Severity | `MEDIUM` | How serious it is |
| File types | `.php` | The rule is only used for PHP files |
| Pattern | `\b(echo\|print)\b ... \$_(GET\|POST...)` | What to search for |
| Message | "User input echoed..." | The advice shown to the user |

The pattern reads: the word `echo` or `print`, then anything except `;`,
then `$_GET`, `$_POST`, `$_REQUEST` or `$_COOKIE`. In plain words: *the
page prints something that came straight from the user*.

A few pattern symbols that appear often:

| Symbol | Meaning |
| --- | --- |
| `\b` | The edge of a word, so `SELECT` does not match inside `SELECTED` |
| `\s` | A space |
| `\w` | A letter, digit or underscore |
| `+` | One or more of the thing before it |
| `*` | Zero or more of the thing before it |
| `[^"]` | Any character except `"` |
| `(a\|b)` | Either `a` or `b` |

### The Python checker (`PyChecker`)

`PyChecker` walks through the syntax tree of a Python file. Each method is
called for one kind of instruction:

| Method | Called for | What it checks |
| --- | --- | --- |
| `visit_Assign` | Every assignment (`x = ...`) | Remembers variables that hold SQL built from changing parts |
| `visit_Call` | Every function call | SQL injection, `eval`/`exec`, shell commands, `pickle`, `yaml.load`, weak hashing, `verify=False` |
| `visit_ExceptHandler` | Every `except` block | A bare `except:` that hides all errors |
| `visit_FunctionDef` | Every function | Functions longer than 60 lines |
| `visit_ClassDef` | Every class | Nothing; it only counts them |
| `finish` | Once, at the end | SQL texts that were built but never seen being executed |

### How SQL injection is found in Python

This is the most important check. The helper `dynamic_sql()` answers one
question: *is this a SQL text that is built from changing parts?*

1. Collect every fixed piece of text in the expression.
2. If none of it contains a SQL word, the answer is **no**.
3. Otherwise, check how the text is put together:

| How the text is built | Example | Answer |
| --- | --- | --- |
| f-string with a blank | `f"SELECT ... {name}"` | yes |
| `+` with a variable | `"SELECT ... " + name` | yes |
| `%` formatting | `"SELECT ... %s" % name` | yes |
| `.format()` | `"SELECT ... {}".format(name)` | yes |
| Two fixed texts | `"SELECT * " + "FROM users"` | no |
| One fixed text | `"SELECT * FROM users WHERE id = ?"` | no |

Then `visit_Call` uses that answer in two situations:

**Situation A - built and executed in one line:**

```python
cur.execute("SELECT * FROM users WHERE id = " + uid)   # reported: SQL001
```

**Situation B - built first, executed later:**

```python
query = "SELECT * FROM users WHERE id = " + uid   # remembered by visit_Assign
cur.execute(query)                                # reported: SQL001
```

For situation B, `visit_Assign` stores the variable name `query` in a list
called `tainted`. When `visit_Call` later sees `execute(query)`, it finds
the name in that list and reports it.

If a SQL text is built from variables but the scanner never sees it
executed, `finish()` reports it as `SQL004` with the lower level `MEDIUM`.

**The safe way is not reported:**

```python
cur.execute("SELECT * FROM users WHERE id = ?", (uid,))   # no finding
```

Here the SQL text is fixed. The value is passed separately, so it can never
change the meaning of the query.

### `scan_file()` - checking one file

1. Open the file and read it as text. If it cannot be opened, report
   `IO001` and continue with the next file.
2. If it is a Python file, build the syntax tree and run `PyChecker`. If
   the tree cannot be built, report `SYN001` (syntax error).
3. Run every pattern rule that applies to this file type, line by line.
   Lines that are only comments are skipped.
4. Remove findings on lines that contain `codescan: ignore`.
5. Sort the findings by line number.

### `collect()` - finding the files

Given one file, it returns just that file. Given a folder, it walks
through every sub-folder, skips the folders in `SKIP_DIRS`, and keeps each
file with a supported ending. The list is sorted, so the report is in the
same order every time.

### `write_html()` - the web-page report

It builds one table row per finding and puts the rows into a simple page.
Two details matter:

- **The page is self-contained.** The styling is inside the file, so it
  opens correctly with no internet.
- **Text is made safe.** Code from the scanned files is passed through
  `html.escape()`, so it is shown as text and cannot run as part of the page.

---

## 2. `setup.bat` - Windows set-up

A `.bat` file is a list of commands for Windows. This one does the following:

1. Go to the folder the file is in.
2. Try the command `python`. If it works, run `setup_env.py` and stop.
3. If not, try the command `py -3`. If it works, run `setup_env.py` and stop.
4. If Python is missing, look for an installer named `python-3*.exe` in
   the same folder.
5. If the installer is there, run it silently. Then ask the user to close
   the window and run `setup.bat` again. (Windows only notices the newly
   installed Python in a new window.)
6. If there is no installer, explain how to get one.

It never downloads anything.

## 3. `setup_env.py` - environment check

It runs five steps and stops with a clear message if one fails:

| Step | What it checks |
| --- | --- |
| 1 | Python is version 3.8 or newer |
| 2 | The seven built-in modules the scanner needs are present |
| 3 | `codescan.py` is in the folder and loads without error |
| 4 | Self-test: an unsafe sample **is** reported, and a safe sample is **not** |
| 5 | On Windows, creates `codescan.bat` so you can type `codescan <folder>` |

Step 4 is the real proof that the scanner works on this computer.

## 4. `benchmark.py` - measuring the scanner

It holds 36 tiny test files in a list called `CASES`. Each one is labelled
either *vulnerable* (it has a real SQL injection) or *safe*.

For each test file, the program:

1. Writes it to a temporary folder.
2. Scans it with `codescan`.
3. Notes whether any SQL rule was reported ("flagged").
4. Compares that with the label.

There are four possible outcomes:

| The file is really... | Scanner flagged it | Scanner stayed silent |
| --- | --- | --- |
| vulnerable | Correct alarm (TP) | Miss (FN) |
| safe | False alarm (FP) | Correctly silent (TN) |

From these counts it works out two scores:

- **Precision** = correct alarms / all alarms. *When the scanner raises an
  alarm, how often is it right?*
- **Recall** = correct alarms / all real problems. *Of all the real
  problems, how many did it find?*

For the Python test files it also runs a simple line-by-line pattern
(`LEXICAL`) for comparison. This shows how much the deep reading helps:
67% for deep reading against 42% for the simple pattern.

The real output is saved in `results/benchmark.txt`.
