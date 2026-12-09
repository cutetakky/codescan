"""Sample file showing the safe way to do what samples/vulnerable/app.py does."""
import ast
import hashlib
import json
import os
import subprocess

DB_PASSWORD = os.environ.get("DB_PASSWORD", "")


def find_user(cur, name):
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    return cur.fetchone()


def delete_user(cur, user_id):
    cur.execute("DELETE FROM users WHERE id = ?", (user_id,))


def calculate(expression):
    return ast.literal_eval(expression)


def ping(host):
    subprocess.run(["ping", host], check=False)


def load_session(blob):
    return json.loads(blob)


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()
