import os, subprocess, pickle, yaml, ssl, requests
from markupsafe import Markup


def read_doc(name):
    # ruleid: python.sink-param-to-path
    return open(os.path.join("/srv/docs", name)).read()


def read_safe(name):
    # ok: python.sink-param-to-path
    return open(os.path.join("/srv/docs", os.path.basename(name))).read()


def run(tool):
    # ruleid: python.sink-param-to-command
    subprocess.run(tool, shell=True)
    # ok: python.sink-param-to-command
    subprocess.run(["ls", shlex.quote(tool)])


def calc(expression):
    # ruleid: python.sink-dynamic-code
    return eval(expression)


def constant():
    # ok: python.sink-dynamic-code
    return eval("1 + 1")


def load(blob, text):
    # ruleid: python.sink-unsafe-deserialization
    obj = pickle.loads(blob)
    # ruleid: python.sink-unsafe-deserialization
    cfg = yaml.load(text)
    # ok: python.sink-unsafe-deserialization
    safe = yaml.safe_load(text)
    return obj, cfg, safe


def find(cursor, user):
    # ruleid: python.sink-sql-text
    cursor.execute(f"SELECT * FROM users WHERE name = '{user}'")
    # ruleid: lead.sql-text-interpolation
    query = f"SELECT id FROM t WHERE owner = {user}"
    # ok: lead.sql-text-interpolation
    query = "SELECT id FROM t WHERE owner = %(owner)s"
    return query


def fetch(url):
    # ruleid: python.sink-tls-verification-off
    requests.get(url, verify=False)
    # ok: python.sink-tls-verification-off
    requests.get(url)
    # ruleid: lead.tls-verification-text
    ctx = ssl.create_default_context(); ctx.verify_mode = ssl.CERT_NONE


def badge(label):
    # ruleid: python.sink-html-output
    return Markup(label)


def card(title):
    # ruleid: lead.html-text-interpolation
    return f"<div class='card'>{title}</div>"
