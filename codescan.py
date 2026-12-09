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
import argparse
import ast
import html
import json
import os
import re
import sys

SQL_KW = re.compile(r"\b(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|DROP\s+TABLE)\b", re.I)
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"}
SEVERITIES = ["HIGH", "MEDIUM", "LOW", "INFO"]
CODE_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".php", ".java", ".cs", ".go", ".rb"}
NON_PY = CODE_EXTS - {".py"}
JS = {".js", ".jsx", ".ts", ".tsx"}
LONG_FUNCTION = 60

# (rule id, severity, file extensions, pattern, message)
REGEX_RULES = [
    ("SQL001", "HIGH", NON_PY,
     re.compile(r"""["'][^"'\n]*\b(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"'\n]*["']\s*[+.]\s*[\w$(]""", re.I),
     "SQL query built by string concatenation - use parameterized queries"),
    ("SQL002", "HIGH", JS,
     re.compile(r"`[^`\n]*\b(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^`\n]*\$\{", re.I),
     "SQL query built with a template literal - use parameterized queries"),
    ("SQL003", "HIGH", {".php"},
     re.compile(r"""["][^"\n]*\b(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"\n]*\$\w""", re.I),
     "PHP variable interpolated into SQL - use prepared statements"),
    ("CMD001", "HIGH", {".php"},
     re.compile(r"\b(system|exec|shell_exec|passthru|popen)\s*\([^)]*\$\w"),
     "Shell command built from a variable - possible command injection"),
    ("CMD002", "HIGH", JS,
     re.compile(r"\b(exec|execSync)\s*\(\s*(`[^`]*\$\{|[^)\n]*\+)"),
     "Shell command built from variables - possible command injection"),
    ("EVAL001", "HIGH", NON_PY,
     re.compile(r"(?<![\w.])eval\s*\("),
     "eval() runs arbitrary code - avoid it"),
    ("XSS001", "MEDIUM", JS,
     re.compile(r"\.(innerHTML|outerHTML)\s*\+?=(?!=)|document\.write\s*\("),
     "Writing raw HTML to the page - possible XSS, use textContent or sanitize"),
    ("XSS002", "MEDIUM", {".php"},
     re.compile(r"\b(echo|print)\b[^;\n]*\$_(GET|POST|REQUEST|COOKIE)"),
     "User input echoed without escaping - possible XSS, use htmlspecialchars()"),
    ("SEC001", "HIGH", CODE_EXTS,
     re.compile(r"""(?i)\b\w*(password|passwd|pwd|secret|api_?key|access_?key|token)\w*\s*[:=]\s*["'][^"'\s]{4,}["']"""),
     "Hardcoded secret - load it from an environment variable or config file"),
    ("SEC002", "HIGH", CODE_EXTS | {".txt", ".env", ".json", ".yml", ".yaml", ".ini", ".cfg"},
     re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b"),
     "Private key or cloud access key stored in a file"),
    ("CRY001", "LOW", NON_PY,
     re.compile(r"(?i)\b(md5|sha1)\s*\(|getInstance\(\s*[\"'](MD5|SHA-?1)[\"']|createHash\(\s*[\"'](md5|sha1)[\"']"),
     "Weak hash (MD5/SHA1) - use SHA-256, or bcrypt/argon2 for passwords"),
]


def dotted(node):
    """Return 'a.b.c' for a Name/Attribute chain, else ''."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


class PyChecker(ast.NodeVisitor):
    """Syntax-tree checks for Python files (more accurate than regex)."""

    def __init__(self, add):
        self.add = add
        self.tainted = {}  # variable name -> line where dynamic SQL was built
        self.functions = 0
        self.classes = 0

    def dynamic_sql(self, node):
        """True if node is a string containing SQL that is built from variables."""
        consts = [n.value for n in ast.walk(node)
                  if isinstance(n, ast.Constant) and isinstance(n.value, str)]
        if not SQL_KW.search(" ".join(consts)):
            return False
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(v, ast.FormattedValue) for v in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            return any(isinstance(n, (ast.Name, ast.Call, ast.Attribute, ast.Subscript))
                       for n in ast.walk(node))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            return node.func.attr == "format"
        return False

    def visit_Assign(self, node):
        if self.dynamic_sql(node.value):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self.tainted[t.id] = node.lineno
        self.generic_visit(node)

    def visit_Call(self, node):
        name = dotted(node.func)
        last = name.split(".")[-1]
        kw = {k.arg: k.value for k in node.keywords if k.arg}

        if last in {"execute", "executemany", "executescript", "raw"} and node.args:
            arg = node.args[0]
            if self.dynamic_sql(arg):
                self.add(node.lineno, "SQL001", "HIGH",
                         "SQL query built from variables - pass values as parameters instead")
            elif isinstance(arg, ast.Name) and arg.id in self.tainted:
                self.add(node.lineno, "SQL001", "HIGH",
                         "Executes '%s', a SQL string built from variables on line %d - "
                         "pass values as parameters instead" % (arg.id, self.tainted[arg.id]))
                self.tainted[arg.id] = None
        if name in {"eval", "exec"}:
            self.add(node.lineno, "EVAL001", "HIGH", "%s() runs arbitrary code - avoid it" % name)
        if name in {"os.system", "os.popen"}:
            self.add(node.lineno, "CMD001", "MEDIUM",
                     "%s runs a shell command - use subprocess.run with a list of arguments" % name)
        if isinstance(kw.get("shell"), ast.Constant) and kw["shell"].value is True:
            self.add(node.lineno, "CMD002", "HIGH",
                     "shell=True - possible command injection, pass a list of arguments instead")
        if name in {"pickle.load", "pickle.loads"}:
            self.add(node.lineno, "DES001", "MEDIUM",
                     "pickle can run code when loading untrusted data - use json instead")
        if name == "yaml.load" and "Loader" not in kw and len(node.args) < 2:
            self.add(node.lineno, "DES002", "MEDIUM", "yaml.load without a Loader - use yaml.safe_load")
        if name in {"hashlib.md5", "hashlib.sha1"}:
            self.add(node.lineno, "CRY001", "LOW",
                     "Weak hash (MD5/SHA1) - use SHA-256, or bcrypt/argon2 for passwords")
        if isinstance(kw.get("verify"), ast.Constant) and kw["verify"].value is False:
            self.add(node.lineno, "TLS001", "MEDIUM", "verify=False disables TLS certificate checks")
        self.generic_visit(node)

    def visit_ExceptHandler(self, node):
        if node.type is None:
            self.add(node.lineno, "PY001", "LOW", "Bare 'except:' hides errors - catch specific exceptions")
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        self.functions += 1
        length = (getattr(node, "end_lineno", node.lineno) or node.lineno) - node.lineno + 1
        if length > LONG_FUNCTION:
            self.add(node.lineno, "PY002", "INFO",
                     "Function '%s' is %d lines long - consider splitting it" % (node.name, length))
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        self.classes += 1
        self.generic_visit(node)

    def finish(self):
        for var, line in self.tainted.items():
            if line:
                self.add(line, "SQL004", "MEDIUM",
                         "SQL string '%s' is built from variables - make sure it is never "
                         "executed without parameters" % var)


def scan_file(path):
    """Return (findings, stats) for one file."""
    findings = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        return [dict(file=path, line=0, rule="IO001", severity="INFO",
                     message="Could not read file: %s" % exc, code="")], {}
    lines = text.splitlines()
    ext = os.path.splitext(path)[1].lower()

    def add(line, rule, severity, message):
        code = lines[line - 1].strip()[:160] if 0 < line <= len(lines) else ""
        findings.append(dict(file=path, line=line, rule=rule, severity=severity,
                             message=message, code=code))

    stats = {"lines": len(lines)}
    if ext == ".py":
        try:
            tree = ast.parse(text, filename=path)
            checker = PyChecker(add)
            checker.visit(tree)
            checker.finish()
            stats.update(functions=checker.functions, classes=checker.classes)
        except SyntaxError as exc:
            add(exc.lineno or 0, "SYN001", "HIGH", "Syntax error: %s" % exc.msg)

    for rule, severity, exts, pattern, message in REGEX_RULES:
        if ext not in exts:
            continue
        for number, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith(("#", "//", "*")):
                continue
            if "codescan: ignore" in line:
                continue
            if pattern.search(line):
                add(number, rule, severity, message)

    findings = [f for f in findings if "codescan: ignore" not in f["code"]]
    findings.sort(key=lambda f: (f["line"], f["rule"]))
    return findings, stats


def collect(target):
    if os.path.isfile(target):
        return [target]
    wanted = CODE_EXTS | {".env"}
    files = []
    for root, dirs, names in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            if os.path.splitext(name)[1].lower() in wanted or name == ".env":
                files.append(os.path.join(root, name))
    return files


def write_html(path, findings, summary):
    colors = {"HIGH": "#c0392b", "MEDIUM": "#d68910", "LOW": "#2874a6", "INFO": "#707b7c"}
    rows = "".join(
        "<tr><td><b style='color:%s'>%s</b></td><td>%s</td><td>%s:%d</td><td>%s<br><code>%s</code></td></tr>"
        % (colors[f["severity"]], f["severity"], f["rule"], html.escape(f["file"]), f["line"],
           html.escape(f["message"]), html.escape(f["code"]))
        for f in findings)
    page = ("<!doctype html><meta charset='utf-8'><title>codescan report</title>"
            "<style>body{font-family:Segoe UI,Arial,sans-serif;margin:2em}table{border-collapse:collapse;width:100%%}"
            "td,th{border:1px solid #ddd;padding:6px 10px;text-align:left;vertical-align:top}"
            "th{background:#f4f4f4}code{color:#555}</style>"
            "<h1>codescan report</h1><p>%s</p>"
            "<table><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Finding</th></tr>%s</table>"
            % (html.escape(summary), rows or "<tr><td colspan=4>No findings.</td></tr>"))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(page)


def main():
    parser = argparse.ArgumentParser(description="Offline code pattern and security scanner.")
    parser.add_argument("target", help="file or folder to scan")
    parser.add_argument("--html", metavar="FILE", help="also write an HTML report")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    parser.add_argument("--min", default="INFO", choices=SEVERITIES, type=str.upper,
                        help="lowest severity to show (default: INFO)")
    args = parser.parse_args()

    if not os.path.exists(args.target):
        sys.exit("Not found: %s" % args.target)

    files = collect(args.target)
    allowed = SEVERITIES[:SEVERITIES.index(args.min) + 1]
    findings, total_lines = [], 0
    for path in files:
        found, stats = scan_file(path)
        total_lines += stats.get("lines", 0)
        findings.extend(f for f in found if f["severity"] in allowed)

    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    summary = "%d files, %d lines scanned - %s" % (
        len(files), total_lines, ", ".join("%d %s" % (counts[s], s) for s in allowed))

    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        current = None
        for f in findings:
            if f["file"] != current:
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
    sys.exit(1 if counts["HIGH"] else 0)


if __name__ == "__main__":
    main()
