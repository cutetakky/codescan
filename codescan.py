#!/usr/bin/env python3
"""codescan - a small offline code pattern and security scanner.

No internet and no extra packages needed (Python 3.8+ standard library only).

Usage:
    python codescan.py <file-or-folder> [--html report.html] [--json] [--min LEVEL]

What it detects:
    * SQL injection (queries built with string concatenation / f-strings / format)
    * Command injection (os.system, shell=True, exec with variables)
    * Dangerous functions (eval, exec, pickle, unsafe yaml.load)
    * Hardcoded passwords / API keys / tokens
    * XSS sinks in JavaScript (innerHTML, document.write)
    * Weak hashing (MD5 / SHA1), disabled TLS verification
    * Syntax errors, bare excepts and very long functions in Python
"""
# ---------------------------------------------------------------------------
# HOW THIS FILE IS ORGANISED (read this first)
#
#   1. Settings        - lists of file types, folders to skip, severity levels.
#   2. REGEX_RULES     - text patterns used for JavaScript, PHP, Java and others.
#   3. PyChecker       - the "deep reading" checks used for Python files.
#   4. scan_file()     - checks ONE file and returns what it found.
#   5. collect()       - makes the list of files to check in a folder.
#   6. write_html()    - writes the web-page report.
#   7. main()          - reads the command you typed and runs everything.
#
# Every module imported below comes with Python itself. None of them uses the
# internet, so the program works fully offline.
# ---------------------------------------------------------------------------
import argparse  # reads the options typed on the command line (--html, --min ...)
import ast       # turns Python source code into a "syntax tree" we can inspect
import html      # makes text safe to put inside a web page
import json      # writes the findings in JSON format
import os        # works with files and folders
import re        # "regular expressions": search patterns for text
import sys       # lets the program stop with a pass/fail exit code

# ---------------------------------------------------------------------------
# 1. SETTINGS
# ---------------------------------------------------------------------------

# A pattern that finds SQL command words (SELECT, INSERT INTO, ...) in a text.
# "\b" means "word boundary", so "SELECTED" does not match.
# "\s+" means "one or more spaces". re.I means upper or lower case both match.
SQL_KW = re.compile(r"\b(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|DROP\s+TABLE)\b", re.I)

# Folders we never look inside: they hold downloaded libraries or build output,
# not code the user wrote.
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"}

# Severity levels, ordered from most serious to least serious.
SEVERITIES = ["HIGH", "MEDIUM", "LOW", "INFO"]

# File endings the scanner understands.
CODE_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".php", ".java", ".cs", ".go", ".rb"}
NON_PY = CODE_EXTS - {".py"}          # every supported language except Python
JS = {".js", ".jsx", ".ts", ".tsx"}   # JavaScript and TypeScript

# A Python function longer than this many lines gets a "too long" note.
LONG_FUNCTION = 60

# ---------------------------------------------------------------------------
# 2. PATTERN RULES (used line by line)
#
# Each rule is a group of five things:
#   (rule id, severity, file types it applies to, search pattern, message)
#
# The scanner tests every line of a file against every rule that applies to
# that file type. If the pattern is found in the line, a finding is reported.
# ---------------------------------------------------------------------------
REGEX_RULES = [
    # SQL001: a quoted text containing a SQL word, followed by "+" or "." and
    # then a name. Example:  "SELECT * FROM users WHERE id = " + id
    # The pattern has two halves joined by "|" (meaning "or"): one for texts
    # in "double quotes" and one for texts in 'single quotes'. Keeping them
    # apart lets a double-quoted text contain a single quote, as in
    # "... WHERE name = '" + name, which is very common in SQL.
    ("SQL001", "HIGH", NON_PY,
     re.compile(r"""(?:"[^"\n]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"\n]*"|'[^'\n]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^'\n]*')\s*[+.]\s*[\w$(]""", re.I),
     "SQL query built by string concatenation - use parameterized queries"),
    # SQL002: a JavaScript template text (`...`) with a SQL word and a ${...}
    # blank. Example:  `SELECT * FROM users WHERE id = ${id}`
    ("SQL002", "HIGH", JS,
     re.compile(r"`[^`\n]*\b(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^`\n]*\$\{", re.I),
     "SQL query built with a template literal - use parameterized queries"),
    # SQL003: a PHP double-quoted text with a SQL word and a $variable inside.
    # Example:  "SELECT * FROM users WHERE id = $id"
    ("SQL003", "HIGH", {".php"},
     re.compile(r"""["][^"\n]*\b(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"\n]*\$\w""", re.I),
     "PHP variable interpolated into SQL - use prepared statements"),
    # CMD001: a PHP function that runs a system command, given a $variable.
    # Example:  system("ping " . $host)
    ("CMD001", "HIGH", {".php"},
     re.compile(r"\b(system|exec|shell_exec|passthru|popen)\s*\([^)]*\$\w"),
     "Shell command built from a variable - possible command injection"),
    # CMD002: JavaScript exec()/execSync() whose command is glued from parts.
    # Example:  exec("ping " + host)
    ("CMD002", "HIGH", JS,
     re.compile(r"\b(exec|execSync)\s*\(\s*(`[^`]*\$\{|[^)\n]*\+)"),
     "Shell command built from variables - possible command injection"),
    # EVAL001: a call to eval(). "(?<![\w.])" means "not part of a longer name",
    # so  my_eval(  and  obj.eval(  are not reported.
    ("EVAL001", "HIGH", NON_PY,
     re.compile(r"(?<![\w.])eval\s*\("),
     "eval() runs arbitrary code - avoid it"),
    # XSS001: writing raw HTML into a web page from JavaScript.
    # "(?!=)" makes sure "==" (a comparison) is not reported.
    ("XSS001", "MEDIUM", JS,
     re.compile(r"\.(innerHTML|outerHTML)\s*\+?=(?!=)|document\.write\s*\("),
     "Writing raw HTML to the page - possible XSS, use textContent or sanitize"),
    # XSS002: PHP printing user input ($_GET, $_POST ...) straight to the page.
    ("XSS002", "MEDIUM", {".php"},
     re.compile(r"\b(echo|print)\b[^;\n]*\$_(GET|POST|REQUEST|COOKIE)"),
     "User input echoed without escaping - possible XSS, use htmlspecialchars()"),
    # SEC001: a name that looks like a secret (password, token, api_key ...)
    # set to a quoted text of 4 or more characters. Example:  password = "abc123"
    ("SEC001", "HIGH", CODE_EXTS,
     re.compile(r"""(?i)\b\w*(password|passwd|pwd|secret|api_?key|access_?key|token)\w*\s*[:=]\s*["'][^"'\s]{4,}["']"""),
     "Hardcoded secret - load it from an environment variable or config file"),
    # SEC002: the first line of a private key file, or an Amazon access key id
    # (they start with "AKIA" followed by 16 capital letters or digits).
    ("SEC002", "HIGH", CODE_EXTS | {".txt", ".env", ".json", ".yml", ".yaml", ".ini", ".cfg"},
     re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b"),
     "Private key or cloud access key stored in a file"),
    # CRY001: use of the old, weak MD5 or SHA-1 hashing methods, in the three
    # common ways they are written in PHP, Java and JavaScript.
    ("CRY001", "LOW", NON_PY,
     re.compile(r"(?i)\b(md5|sha1)\s*\(|getInstance\(\s*[\"'](MD5|SHA-?1)[\"']|createHash\(\s*[\"'](md5|sha1)[\"']"),
     "Weak hash (MD5/SHA1) - use SHA-256, or bcrypt/argon2 for passwords"),
]


# ---------------------------------------------------------------------------
# 3. DEEP READING FOR PYTHON FILES
#
# Python can turn its own source code into a "syntax tree": a structure where
# every instruction is a "node" (a function call, an assignment, and so on).
# Looking at nodes is more exact than searching text, because we know what
# each piece of code really is (a call, a comment, a text ...).
# ---------------------------------------------------------------------------
def dotted(node):
    """Return 'a.b.c' for a Name/Attribute chain, else ''."""
    # Example: for the code  os.path.join  this returns the text "os.path.join".
    parts = []
    # Walk from the right-most name to the left: join -> path -> os.
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    # The parts were collected right-to-left, so reverse them before joining.
    return ".".join(reversed(parts))


class PyChecker(ast.NodeVisitor):
    """Syntax-tree checks for Python files (more accurate than regex)."""
    # ast.NodeVisitor walks through the whole tree for us. For every node it
    # calls the method named "visit_" + the node type. For example, each
    # function call in the scanned file triggers visit_Call() below.

    def __init__(self, add):
        self.add = add      # the function used to record a finding
        self.tainted = {}  # variable name -> line where dynamic SQL was built
        self.functions = 0  # how many functions the file has (for statistics)
        self.classes = 0    # how many classes the file has (for statistics)

    def dynamic_sql(self, node):
        """True if node is a string containing SQL that is built from variables."""
        # Step 1: collect every fixed piece of text inside this expression.
        consts = [n.value for n in ast.walk(node)
                  if isinstance(n, ast.Constant) and isinstance(n.value, str)]
        # Step 2: if none of that text contains a SQL word, it is not SQL.
        if not SQL_KW.search(" ".join(consts)):
            return False
        # Step 3: is the text built from changing parts? Check the four
        # common ways of gluing text together in Python.
        # (a) f-string with a blank:   f"SELECT ... {name}"
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(v, ast.FormattedValue) for v in node.values)
        # (b) "+" gluing or "%" formatting:   "SELECT ..." + name
        #     It only counts if a variable, call, attribute or item is involved.
        #     Two fixed texts glued together ("a" + "b") are safe.
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            return any(isinstance(n, (ast.Name, ast.Call, ast.Attribute, ast.Subscript))
                       for n in ast.walk(node))
        # (c) the .format() method:   "SELECT ... {}".format(name)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            return node.func.attr == "format"
        # Anything else (for example one plain fixed text) is treated as safe.
        return False

    def visit_Assign(self, node):
        # Called for every assignment, such as:   query = "SELECT ..." + name
        # If the right side is SQL built from variables, remember the variable
        # name and the line number. We check later whether it gets executed.
        if self.dynamic_sql(node.value):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self.tainted[t.id] = node.lineno
        self.generic_visit(node)  # keep walking into the parts of this node

    def visit_Call(self, node):
        # Called for every function call in the scanned file.
        name = dotted(node.func)        # full name, for example "cur.execute"
        last = name.split(".")[-1]      # last part only, for example "execute"
        # The named arguments of the call, for example {"shell": True}.
        kw = {k.arg: k.value for k in node.keywords if k.arg}

        # --- SQL injection: calls that send a query to a database ---
        if last in {"execute", "executemany", "executescript", "raw"} and node.args:
            arg = node.args[0]  # the first argument is the SQL text
            if self.dynamic_sql(arg):
                # The SQL is built from variables right inside the call.
                self.add(node.lineno, "SQL001", "HIGH",
                         "SQL query built from variables - pass values as parameters instead")
            elif isinstance(arg, ast.Name) and arg.id in self.tainted:
                # The SQL was built earlier, stored in a variable, and is
                # executed here.
                self.add(node.lineno, "SQL001", "HIGH",
                         "Executes '%s', a SQL string built from variables on line %d - "
                         "pass values as parameters instead" % (arg.id, self.tainted[arg.id]))
                # Mark it as "already reported" so finish() does not repeat it.
                self.tainted[arg.id] = None
        # --- Running text as code ---
        if name in {"eval", "exec"}:
            self.add(node.lineno, "EVAL001", "HIGH", "%s() runs arbitrary code - avoid it" % name)
        # --- Running system commands through the shell ---
        if name in {"os.system", "os.popen"}:
            self.add(node.lineno, "CMD001", "MEDIUM",
                     "%s runs a shell command - use subprocess.run with a list of arguments" % name)
        # Any call with the argument shell=True (usually subprocess.run).
        if isinstance(kw.get("shell"), ast.Constant) and kw["shell"].value is True:
            self.add(node.lineno, "CMD002", "HIGH",
                     "shell=True - possible command injection, pass a list of arguments instead")
        # --- Unsafe loading of saved data ---
        if name in {"pickle.load", "pickle.loads"}:
            self.add(node.lineno, "DES001", "MEDIUM",
                     "pickle can run code when loading untrusted data - use json instead")
        # yaml.load is unsafe unless a Loader is given (by name or as the
        # second argument).
        if name == "yaml.load" and "Loader" not in kw and len(node.args) < 2:
            self.add(node.lineno, "DES002", "MEDIUM", "yaml.load without a Loader - use yaml.safe_load")
        # --- Weak hashing ---
        if name in {"hashlib.md5", "hashlib.sha1"}:
            self.add(node.lineno, "CRY001", "LOW",
                     "Weak hash (MD5/SHA1) - use SHA-256, or bcrypt/argon2 for passwords")
        # --- Security check of web connections switched off (verify=False) ---
        if isinstance(kw.get("verify"), ast.Constant) and kw["verify"].value is False:
            self.add(node.lineno, "TLS001", "MEDIUM", "verify=False disables TLS certificate checks")
        self.generic_visit(node)  # keep walking: calls can be inside calls

    def visit_ExceptHandler(self, node):
        # Called for every "except" block. A bare "except:" (no error type
        # named) catches everything and can hide real bugs.
        if node.type is None:
            self.add(node.lineno, "PY001", "LOW", "Bare 'except:' hides errors - catch specific exceptions")
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        # Called for every function definition ("def ...").
        self.functions += 1
        # Length = last line - first line + 1.
        length = (getattr(node, "end_lineno", node.lineno) or node.lineno) - node.lineno + 1
        if length > LONG_FUNCTION:
            self.add(node.lineno, "PY002", "INFO",
                     "Function '%s' is %d lines long - consider splitting it" % (node.name, length))
        self.generic_visit(node)

    # "async def" functions are checked in exactly the same way.
    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        # Called for every class definition. We only count them.
        self.classes += 1
        self.generic_visit(node)

    def finish(self):
        # Called once, after the whole file has been walked.
        # Any SQL text that was built from variables but never seen being
        # executed still gets a softer (MEDIUM) warning.
        for var, line in self.tainted.items():
            if line:  # None means it was already reported as SQL001
                self.add(line, "SQL004", "MEDIUM",
                         "SQL string '%s' is built from variables - make sure it is never "
                         "executed without parameters" % var)


# ---------------------------------------------------------------------------
# 4. CHECK ONE FILE
# ---------------------------------------------------------------------------
def scan_file(path):
    """Return (findings, stats) for one file."""
    findings = []
    # Read the whole file as text. errors="replace" means unusual characters
    # are swapped for a placeholder, so odd files never crash the scanner.
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        # The file could not be opened: report that and move on.
        return [dict(file=path, line=0, rule="IO001", severity="INFO",
                     message="Could not read file: %s" % exc, code="")], {}
    lines = text.splitlines()                   # the file as a list of lines
    ext = os.path.splitext(path)[1].lower()     # the file ending, like ".py"

    def add(line, rule, severity, message):
        # Record one finding. "code" is the line of source code that caused
        # it (cut to 160 characters), shown in the report.
        code = lines[line - 1].strip()[:160] if 0 < line <= len(lines) else ""
        findings.append(dict(file=path, line=line, rule=rule, severity=severity,
                             message=message, code=code))

    stats = {"lines": len(lines)}
    # --- Deep reading, only for Python files ---
    if ext == ".py":
        try:
            tree = ast.parse(text, filename=path)  # build the syntax tree
            checker = PyChecker(add)
            checker.visit(tree)                    # walk the tree, run checks
            checker.finish()                       # report left-over SQL texts
            stats.update(functions=checker.functions, classes=checker.classes)
        except SyntaxError as exc:
            # Python could not understand the file at all.
            add(exc.lineno or 0, "SYN001", "HIGH", "Syntax error: %s" % exc.msg)

    # --- Pattern search, line by line, for every file type ---
    for rule, severity, exts, pattern, message in REGEX_RULES:
        if ext not in exts:
            continue  # this rule is not meant for this file type
        for number, line in enumerate(lines, 1):  # line numbers start at 1
            stripped = line.lstrip()
            # Skip lines that are only a comment.
            if stripped.startswith(("#", "//", "*")):
                continue
            # Skip lines the user marked as a known false alarm.
            if "codescan: ignore" in line:
                continue
            if pattern.search(line):
                add(number, rule, severity, message)

    # Remove findings on lines marked "codescan: ignore" (this also covers
    # the findings from the Python deep reading above).
    findings = [f for f in findings if "codescan: ignore" not in f["code"]]
    # Sort by line number, then by rule id, so the report reads top to bottom.
    findings.sort(key=lambda f: (f["line"], f["rule"]))
    return findings, stats


# ---------------------------------------------------------------------------
# 5. MAKE THE LIST OF FILES TO CHECK
# ---------------------------------------------------------------------------
def collect(target):
    # A single file was given: check just that file.
    if os.path.isfile(target):
        return [target]
    # A folder was given: find every supported file in it and its sub-folders.
    wanted = CODE_EXTS | {".env"}
    files = []
    for root, dirs, names in os.walk(target):
        # Remove the skipped folders so os.walk does not go into them.
        # Sorting gives the same order on every run and every computer.
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            if os.path.splitext(name)[1].lower() in wanted or name == ".env":
                files.append(os.path.join(root, name))
    return files


# ---------------------------------------------------------------------------
# 6. WRITE THE WEB-PAGE (HTML) REPORT
# ---------------------------------------------------------------------------
def write_html(path, findings, summary):
    # One colour for each severity level.
    colors = {"HIGH": "#c0392b", "MEDIUM": "#d68910", "LOW": "#2874a6", "INFO": "#707b7c"}
    # Build one table row per finding. html.escape() makes sure that code
    # taken from the scanned files is shown as text and cannot act as HTML.
    rows = "".join(
        "<tr><td><b style='color:%s'>%s</b></td><td>%s</td><td>%s:%d</td><td>%s<br><code>%s</code></td></tr>"
        % (colors[f["severity"]], f["severity"], f["rule"], html.escape(f["file"]), f["line"],
           html.escape(f["message"]), html.escape(f["code"]))
        for f in findings)
    # The whole page is one text. The styling is inside the page itself, so
    # the report loads nothing from the internet. ("%%" is a literal "%".)
    page = ("<!doctype html><meta charset='utf-8'><title>codescan report</title>"
            "<style>body{font-family:Segoe UI,Arial,sans-serif;margin:2em}table{border-collapse:collapse;width:100%%}"
            "td,th{border:1px solid #ddd;padding:6px 10px;text-align:left;vertical-align:top}"
            "th{background:#f4f4f4}code{color:#555}</style>"
            "<h1>codescan report</h1><p>%s</p>"
            "<table><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Finding</th></tr>%s</table>"
            % (html.escape(summary), rows or "<tr><td colspan=4>No findings.</td></tr>"))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(page)


# ---------------------------------------------------------------------------
# 7. THE MAIN PROGRAM
# ---------------------------------------------------------------------------
def main():
    # Describe the command-line options the program accepts.
    parser = argparse.ArgumentParser(description="Offline code pattern and security scanner.")
    parser.add_argument("target", help="file or folder to scan")
    parser.add_argument("--html", metavar="FILE", help="also write an HTML report")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    # type=str.upper lets the user type "high" or "HIGH".
    parser.add_argument("--min", default="INFO", choices=SEVERITIES, type=str.upper,
                        help="lowest severity to show (default: INFO)")
    args = parser.parse_args()

    # Stop with a clear message if the file or folder does not exist.
    if not os.path.exists(args.target):
        sys.exit("Not found: %s" % args.target)

    files = collect(args.target)
    # The levels to show. Example: --min MEDIUM gives ["HIGH", "MEDIUM"].
    allowed = SEVERITIES[:SEVERITIES.index(args.min) + 1]
    findings, total_lines = [], 0
    # Check every file and keep only the findings at the wanted levels.
    for path in files:
        found, stats = scan_file(path)
        total_lines += stats.get("lines", 0)
        findings.extend(f for f in found if f["severity"] in allowed)

    # Count the findings at each level and build the one-line summary.
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    summary = "%d files, %d lines scanned - %s" % (
        len(files), total_lines, ", ".join("%d %s" % (counts[s], s) for s in allowed))

    if args.json:
        # JSON output, for other programs to read.
        print(json.dumps(findings, indent=2))
    else:
        # Plain text output, grouped by file.
        current = None
        for f in findings:
            if f["file"] != current:   # a new file starts: print its name once
                current = f["file"]
                print("\n" + current)
            print("  line %-4d [%-6s] %s  %s" % (f["line"], f["severity"], f["rule"], f["message"]))
            if f["code"]:
                print("            > " + f["code"])
        print("\n" + summary)
    if args.html:
        write_html(args.html, findings, summary)
        if not args.json:
            print("HTML report written to " + args.html)
    # Exit code 1 means "at least one HIGH finding", 0 means "none".
    # Other tools can use this as a pass/fail signal.
    sys.exit(1 if counts["HIGH"] else 0)


# Run main() only when this file is started directly (python codescan.py ...),
# not when another file imports it (as benchmark.py and setup_env.py do).
if __name__ == "__main__":
    main()
