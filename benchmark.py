#!/usr/bin/env python3
"""Micro-benchmark for codescan.py: 36 labelled SQL-injection test cases.

Usage:  python benchmark.py        (codescan.py must be in the same folder)

Each case is a tiny source file labelled vulnerable (True) or safe (False).
A case counts as "flagged" when codescan reports any SQL rule on it.
For the Python cases a purely lexical (regex, line-by-line) baseline is run
too, so the syntax-tree tier can be compared against pattern matching alone.
"""
import os        # works with files and folders
import re        # search patterns, used by the simple comparison checker
import tempfile  # makes a temporary folder that is deleted afterwards

import codescan  # the scanner being tested (codescan.py in this folder)

# The 36 test cases. Each one is a group of four things:
#   (name, file ending, True if it has a real problem / False if it is safe,
#    the source code of the tiny test file)
# "\n" inside the source code means "start a new line".
# (name, extension, vulnerable?, source)
CASES = [
    # ---------- Python, vulnerable ----------
    ("py_concat", ".py", True, 'def f(cur, uid):\n    cur.execute("SELECT * FROM users WHERE id = " + uid)\n'),
    ("py_fstring", ".py", True, 'def f(cur, n):\n    cur.execute(f"SELECT * FROM users WHERE name = \'{n}\'")\n'),
    ("py_percent", ".py", True, 'def f(cur, n):\n    cur.execute("SELECT * FROM users WHERE name = \'%s\'" % n)\n'),
    ("py_format", ".py", True, 'def f(cur, n):\n    cur.execute("SELECT * FROM users WHERE name = \'{}\'".format(n))\n'),
    ("py_variable", ".py", True, 'def f(cur, n):\n    q = "DELETE FROM users WHERE name = \'" + n + "\'"\n    cur.execute(q)\n'),
    ("py_multiline", ".py", True, 'def f(cur, a, b):\n    cur.execute(\n        "SELECT * FROM t "\n        "WHERE a = " + a +\n        " AND b = " + b\n    )\n'),
    ("py_django_raw", ".py", True, 'def f(User, n):\n    return User.objects.raw("SELECT * FROM auth_user WHERE username = \'%s\'" % n)\n'),
    ("py_alias", ".py", True, 'def f(cur, n):\n    q = f"SELECT * FROM users WHERE name = \'{n}\'"\n    q2 = q\n    cur.execute(q2)\n'),
    ("py_augassign", ".py", True, 'def f(cur, n):\n    q = "SELECT * FROM users WHERE name = "\n    q += n\n    cur.execute(q)\n'),
    ("py_helper", ".py", True, 'def build(n):\n    return "SELECT * FROM users WHERE name = " + n\n\ndef f(cur, n):\n    cur.execute(build(n))\n'),
    ("py_join", ".py", True, 'def f(cur, n):\n    q = " ".join(["SELECT * FROM users WHERE name =", n])\n    cur.execute(q)\n'),
    ("py_attribute", ".py", True, 'class R:\n    def prep(self, n):\n        self.q = "SELECT * FROM users WHERE name = " + n\n    def run(self, cur):\n        cur.execute(self.q)\n'),
    # ---------- Python, safe ----------
    ("py_param_qmark", ".py", False, 'def f(cur, uid):\n    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))\n'),
    ("py_param_pct", ".py", False, 'def f(cur, n):\n    cur.execute("SELECT * FROM users WHERE name = %s", (n,))\n'),
    ("py_param_named", ".py", False, 'def f(cur, n):\n    cur.execute("SELECT * FROM users WHERE name = :n", {"n": n})\n'),
    ("py_const_concat", ".py", False, 'def f(cur):\n    cur.execute("SELECT * FROM users " + "WHERE active = 1")\n'),
    ("py_const_var", ".py", False, 'def f(cur):\n    q = "SELECT count(*) FROM users"\n    cur.execute(q)\n'),
    ("py_orm", ".py", False, 'def f(User, n):\n    return User.objects.filter(username=n).first()\n'),
    ("py_log_only", ".py", False, 'def f(log, cur, uid):\n    log.info(f"running SELECT for user {uid}")\n    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))\n'),
    ("py_comment", ".py", False, 'def f(cur, uid):\n    # old: cur.execute("SELECT * FROM users WHERE id = " + uid)\n    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))\n'),
    ("py_const_table", ".py", False, 'TABLE = "users"\n\ndef f(cur):\n    cur.execute("SELECT * FROM " + TABLE)\n'),
    ("py_int_cast", ".py", False, 'def f(cur, uid):\n    cur.execute("SELECT * FROM users WHERE id = " + str(int(uid)))\n'),
    ("py_whitelist", ".py", False, 'ALLOWED = {"name", "email"}\n\ndef f(cur, col):\n    if col not in ALLOWED:\n        raise ValueError(col)\n    cur.execute("SELECT " + col + " FROM users")\n'),
    ("py_ui_text", ".py", False, 'def f(name):\n    msg = "Please select an option, " + name\n    print(msg)\n'),
    # ---------- other languages, vulnerable ----------
    ("js_concat", ".js", True, 'function f(db, id) {\n  return db.query("SELECT * FROM users WHERE id = " + id);\n}\n'),
    ("js_template", ".js", True, 'function f(db, id) {\n  return db.query(`SELECT * FROM users WHERE id = ${id}`);\n}\n'),
    ("js_multiline", ".js", True, 'function f(db, id) {\n  const q = "SELECT * FROM users WHERE id = " +\n    id;\n  return db.query(q);\n}\n'),
    ("php_interp", ".php", True, '<?php\n$r = mysqli_query($c, "SELECT * FROM users WHERE id = $id");\n'),
    ("php_concat", ".php", True, '<?php\n$r = mysqli_query($c, "SELECT * FROM users WHERE id = " . $_GET["id"]);\n'),
    ("java_concat", ".java", True, 'class A {\n  void f(java.sql.Statement s, String id) throws Exception {\n    s.executeQuery("SELECT * FROM users WHERE id = " + id);\n  }\n}\n'),
    # ---------- other languages, safe ----------
    ("js_param", ".js", False, 'function f(db, id) {\n  return db.query("SELECT * FROM users WHERE id = ?", [id]);\n}\n'),
    ("js_const", ".js", False, 'function f(db) {\n  return db.query("SELECT count(*) FROM users");\n}\n'),
    ("js_ui_text", ".js", False, 'function f(version) {\n  return "Update available: " + version;\n}\n'),
    ("php_prepared", ".php", False, '<?php\n$st = $pdo->prepare("SELECT * FROM users WHERE id = ?");\n$st->execute([$id]);\n'),
    ("java_prepared", ".java", False, 'class A {\n  void f(java.sql.Connection c, String id) throws Exception {\n    java.sql.PreparedStatement p = c.prepareStatement("SELECT * FROM users WHERE id = ?");\n    p.setString(1, id);\n  }\n}\n'),
    ("java_ui_text", ".java", False, 'class A {\n  String f(String name) {\n    return "Select an item, " + name;\n  }\n}\n'),
]

# Lexical baseline for Python: SQL keyword inside a string literal on a line
# that also shows concatenation, %-formatting, .format() or an f-string hole.
LEXICAL = re.compile(
    r"""(?i)(f["'][^"'\n]*\b(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"'\n]*\{)"""
    r"""|(["'][^"'\n]*\b(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^"'\n]*["']\s*(\+|%|\.format\())""")


def metrics(results):
    # "results" is a list of pairs: (is it really vulnerable?, was it flagged?)
    # Count the four possible outcomes:
    tp = sum(1 for vuln, hit in results if vuln and hit)          # correct alarm
    fp = sum(1 for vuln, hit in results if not vuln and hit)      # false alarm
    fn = sum(1 for vuln, hit in results if vuln and not hit)      # miss
    tn = sum(1 for vuln, hit in results if not vuln and not hit)  # correctly silent
    # Precision: of all alarms, what share was correct?
    precision = tp / (tp + fp) if tp + fp else 0.0
    # Recall: of all real problems, what share was found?
    recall = tp / (tp + fn) if tp + fn else 0.0
    # F1: one number that combines precision and recall.
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return tp, fp, fn, tn, precision, recall, f1


def main():
    # For each case name: was it flagged by codescan / by the simple checker?
    tool, lexical = {}, {}
    # Write every test case to a real file in a temporary folder and scan it.
    with tempfile.TemporaryDirectory() as tmp:
        for name, ext, vuln, source in CASES:
            path = os.path.join(tmp, name + ext)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(source)
            findings, _ = codescan.scan_file(path)
            # "Flagged" means codescan reported any SQL rule (SQL001-SQL004).
            tool[name] = any(f["rule"].startswith("SQL") for f in findings)
            # For Python cases, also run the simple line-by-line checker.
            if ext == ".py":
                lexical[name] = any(LEXICAL.search(line) for line in source.splitlines())

    # Print one row per test case, with "ok", "MISS" or "FALSE ALARM".
    print("%-16s %-10s %-8s %s" % ("case", "label", "codescan", "lexical"))
    for name, ext, vuln, _ in CASES:
        ok = "ok" if tool[name] == vuln else ("MISS" if vuln else "FALSE ALARM")
        print("%-16s %-10s %-8s %-8s %s" % (name, "vulnerable" if vuln else "safe",
                                           "flag" if tool[name] else "-",
                                           ("flag" if lexical[name] else "-") if name in lexical else "",
                                           ok))

    # Print the scores for four groups of test cases.
    groups = [
        ("Python, syntax-tree tier", [(v, tool[n]) for n, e, v, _ in CASES if e == ".py"]),
        ("Python, lexical baseline", [(v, lexical[n]) for n, e, v, _ in CASES if e == ".py"]),
        ("Other languages, regex tier", [(v, tool[n]) for n, e, v, _ in CASES if e != ".py"]),
        ("All cases, codescan", [(v, tool[n]) for n, e, v, _ in CASES]),
    ]
    print("\n%-28s %3s %3s %3s %3s  %9s %6s %5s" % ("group", "TP", "FP", "FN", "TN", "precision", "recall", "F1"))
    for label, results in groups:
        print("%-28s %3d %3d %3d %3d  %9.2f %6.2f %5.2f" % ((label,) + metrics(results)))


# Run main() only when this file is started directly.
if __name__ == "__main__":
    main()
