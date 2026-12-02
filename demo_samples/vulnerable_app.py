"""CyberGuard AI demo target: an intentionally vulnerable Flask API (NEVER deploy).

It contains one real instance of each critical class the SAST engine detects:
SQL injection, command injection, code injection, hardcoded secrets, unsafe deserialization,
path traversal and broken access control (missing auth + IDOR).
"""
import os
import pickle
import sqlite3
import subprocess

import yaml
from flask import Flask, request, send_file

app = Flask(__name__)

SECRET_KEY = "dev-super-secret-key-123"
ADMIN_PASSWORD = "admin123!"
DB_PATH = "demo.db"


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS invoices (id INTEGER PRIMARY KEY, owner TEXT, amount REAL)")
    if not conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
        conn.execute("INSERT INTO users (name, email) VALUES ('alice', 'alice@example.com'), ('bob', 'bob@example.com')")
        conn.execute("INSERT INTO invoices (owner, amount) VALUES ('alice', 120.5), ('bob', 99.0)")
    conn.commit()
    conn.close()


init_db()


@app.route("/lookup")
def lookup():
    name = request.args.get("name", "")
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(f"SELECT id, name, email FROM users WHERE name = '{name}'").fetchone()
    return str(row)


@app.route("/search")
def search():
    term = request.args.get("q", "")
    query = "SELECT id, name FROM users WHERE name LIKE '%" + term + "%'"
    conn = sqlite3.connect(DB_PATH)
    return str(conn.execute(query).fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    os.system("ping -c 1 " + host)
    out = subprocess.check_output(f"nslookup {host}", shell=True)
    return out


@app.route("/calc")
def calc():
    expr = request.args.get("expr", "1+1")
    return str(eval(expr))


@app.route("/import", methods=["POST"])
def import_data():
    blob = request.get_data()
    obj = pickle.loads(blob)
    cfg = yaml.load(request.data)
    return str((obj, cfg))


@app.route("/download")
def download():
    filename = request.args.get("file", "report.txt")
    return send_file(os.path.join("/srv/files", filename))


@app.route("/read")
def read_file():
    path = request.args.get("path", "notes.txt")
    with open(path) as fh:
        return fh.read()


@app.route("/admin/delete_user/<int:user_id>", methods=["POST"])
def delete_user(user_id):
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    return "deleted"


@app.route("/invoices/<int:invoice_id>")
def get_invoice(invoice_id):
    conn = sqlite3.connect(DB_PATH)
    return str(conn.execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,)).fetchone())


if __name__ == "__main__":
    app.run(debug=True)
