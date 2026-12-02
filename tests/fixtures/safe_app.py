"""Hardened counterpart of vulnerable_app.py - the SAST scanner must report ZERO findings here
(guards against false positives)."""
import json
import os
import sqlite3
import subprocess
from pathlib import Path

import jwt
import requests
import yaml
from flask import Flask, abort, request, send_from_directory
from flask_login import current_user, login_required
from werkzeug.utils import secure_filename

app = Flask(__name__)

DB_PASSWORD = os.environ["DB_PASSWORD"]
PASSWORD_ENV = "DB_PASSWORD"
TOKEN_URL = "https://auth.example.com/oauth/token"
SECRET_NAME = "prod/db/credentials"
TOKEN_TYPE = {"token_type": "bearer"}
BASE = Path("/srv/files").resolve()


@app.route("/lookup")
def lookup():
    name = request.args.get("name")
    conn = sqlite3.connect("app.db")
    row = conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchone()
    return str(row)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    out = subprocess.run(["ping", "-c", "1", host], capture_output=True, check=False)
    return out.stdout


@app.route("/calc")
def calc():
    return str(eval("1 + 1"))


@app.route("/load", methods=["POST"])
def load_blob():
    data = json.loads(request.get_data())
    cfg = yaml.safe_load(request.data)
    return str((data, cfg))


@app.route("/download")
def download():
    filename = secure_filename(request.args.get("file", ""))
    target = (BASE / filename).resolve()
    if not target.is_relative_to(BASE):
        abort(400)
    return send_from_directory(BASE, filename)


@app.route("/admin/users/<int:user_id>", methods=["DELETE"])
@login_required
def remove_user(user_id):
    if not current_user.is_admin:
        abort(403)
    conn = sqlite3.connect("app.db")
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    return "", 204


@app.route("/invoices/<int:invoice_id>")
@login_required
def get_invoice(invoice_id):
    conn = sqlite3.connect("app.db")
    row = conn.execute("SELECT * FROM invoices WHERE id = ? AND owner_id = ?", (invoice_id, current_user.id)).fetchone()
    return str(row) if row else abort(404)


def read_token(token):
    return jwt.decode(token, os.environ["JWT_KEY"], algorithms=["HS256"])


def fetch(url):
    return requests.get(url, timeout=10)


if __name__ == "__main__":
    app.run(debug=False)
