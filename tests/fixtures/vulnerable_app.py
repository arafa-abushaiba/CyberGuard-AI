"""Intentionally vulnerable Flask app used as SAST test input. NEVER deploy.

Every line that must be reported carries a trailing VULN marker comment listing rule ids; the test
suite derives the expected (rule, line) pairs from these markers, so line numbers are verified exactly.
"""
import os
import pickle
import sqlite3
import subprocess

import jwt
import psycopg2
import requests
import yaml
from flask import Flask, request, send_file

app = Flask(__name__)

DB_PASSWORD = "SuperSecret123!"  # VULN: CG-SECRET-001
AWS_ACCESS = "AKIAIOSFODNN7EXAMPLE"  # VULN: CG-SECRET-001


def login_required(fn):
    return fn


@app.route("/lookup")
def lookup():
    name = request.args.get("name")
    conn = sqlite3.connect("app.db")
    row = conn.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchone()  # VULN: CG-SQLI-001
    return str(row)


@app.route("/search")
def search():
    term = request.args.get("q", "")
    query = "SELECT * FROM items WHERE title LIKE '%" + term + "%'"
    conn = sqlite3.connect("app.db")
    return str(conn.execute(query).fetchall())  # VULN: CG-SQLI-001


@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system("ping -c 1 " + host)  # VULN: CG-CMDI-001
    out = subprocess.check_output(f"nslookup {host}", shell=True)  # VULN: CG-CMDI-001
    return out


@app.route("/calc")
def calc():
    expr = request.args.get("expr")
    return str(eval(expr))  # VULN: CG-CMDI-002


@app.route("/load", methods=["POST"])
def load_blob():
    blob = request.get_data()
    obj = pickle.loads(blob)  # VULN: CG-DESER-001
    cfg = yaml.load(request.data)  # VULN: CG-DESER-001
    return str((obj, cfg))


@app.route("/download")
def download():
    filename = request.args.get("file")
    return send_file(os.path.join("/srv/files", filename))  # VULN: CG-PATH-001


@app.route("/read")
def read_file():
    path = request.args.get("path")
    with open(path) as fh:  # VULN: CG-PATH-001
        return fh.read()


@app.route("/admin/delete_user/<int:user_id>", methods=["POST"])
def delete_user(user_id):  # VULN: CG-BAC-001, CG-BAC-002
    conn = sqlite3.connect("app.db")
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    return "deleted"


@app.route("/invoices/<int:invoice_id>")
@login_required
def get_invoice(invoice_id):  # VULN: CG-BAC-002
    conn = sqlite3.connect("app.db")
    return str(conn.execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,)).fetchone())


def read_token(token):
    return jwt.decode(token, options={"verify_signature": False})  # VULN: CG-BAC-003


def fetch(url):
    return requests.get(url, verify=False)  # VULN: CG-CFG-002


def connect_db():
    return psycopg2.connect(host="db", password="Pr0dPassw0rd")  # VULN: CG-SECRET-001


if __name__ == "__main__":
    app.run(debug=True)  # VULN: CG-CFG-001
