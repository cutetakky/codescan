"""Sample file with deliberate security mistakes. Do not copy this code."""
import hashlib
import os
import pickle
import subprocess

import requests
import yaml

DB_PASSWORD = "SuperSecret123"


def find_user(cur, name):
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return cur.fetchone()


def delete_user(cur, user_id):
    query = f"DELETE FROM users WHERE id = {user_id}"
    cur.execute(query)


def calculate(expression):
    return eval(expression)


def ping(host):
    os.system("ping " + host)
    subprocess.run("nslookup " + host, shell=True)


def load_session(blob):
    return pickle.loads(blob)


def load_config(text):
    return yaml.load(text)


def fingerprint(data):
    return hashlib.md5(data).hexdigest()


def fetch(url):
    try:
        return requests.get(url, verify=False).text
    except:
        return None
