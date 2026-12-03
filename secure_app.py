"""Remediated version of vulnerable_app.py."""
import base64
import json
import os
import re
import secrets
import sqlite3
import subprocess
from functools import wraps

from flask import Flask, request, session, abort, jsonify
from markupsafe import escape
from werkzeug.exceptions import HTTPException
from werkzeug.security import generate_password_hash, check_password_hash, safe_join

app = Flask(__name__)
# R1: secrets come from the environment, never from source code
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_ENV") == "production",
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=1 * 1024 * 1024,
)
DB = os.environ.get("DB_PATH", "secure.db")
FILES_DIR = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", "files"))
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,252}$")


def get_db():
    return sqlite3.connect(DB)


def init_db():
    db = get_db()
    db.execute("DROP TABLE IF EXISTS users")
    db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, "
               "password TEXT, email TEXT, role TEXT)")
    initial = os.environ.get("ADMIN_INITIAL_PASSWORD") or secrets.token_urlsafe(16)
    # R3: salted, slow hashes (scrypt via werkzeug)
    for u, p, e, r in [("admin", initial, "admin@corp.test", "admin"),
                       ("alice", "alicepw", "alice@corp.test", "user"),
                       ("bob", "bobpw", "bob@corp.test", "user")]:
        db.execute("INSERT INTO users (username,password,email,role) VALUES (?,?,?,?)",
                   (u, generate_password_hash(p), e, r))
    db.commit()
    db.close()


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


def require_csrf():
    sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
    if not secrets.compare_digest(sent, session.get("csrf", "")):
        abort(403)


def login_required(f):
    @wraps(f)
    def wrapper(*a, **k):
        if "uid" not in session:
            abort(401)
        return f(*a, **k)
    return wrapper


@app.after_request
def headers(resp):
    # R10: defence-in-depth headers
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    return resp


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    # R2: parameterised query
    row = get_db().execute("SELECT id, username, role, password FROM users WHERE username = ?",
                           (username,)).fetchone()
    if row and check_password_hash(row[3], password):
        session.clear()                      # prevent session fixation
        session["uid"], session["user"], session["role"] = row[0], row[1], row[2]
        return jsonify(message="Welcome", csrf_token=csrf_token())
    return jsonify(error="Invalid credentials"), 401   # generic message


@app.route("/search")
def search():
    q = request.args.get("q", "")[:50]
    rows = get_db().execute("SELECT username FROM users WHERE username LIKE ?",
                            (f"%{q}%",)).fetchall()
    # R4: output encoding
    return f"<h1>Results for {escape(q)}</h1>" + "<br>".join(str(escape(r[0])) for r in rows)


@app.route("/user/<int:uid>")
@login_required
def profile(uid):
    # R5: object-level authorisation
    if uid != session["uid"] and session.get("role") != "admin":
        abort(403)
    row = get_db().execute("SELECT username, email, role FROM users WHERE id=?", (uid,)).fetchone()
    if not row:
        abort(404)
    return jsonify(username=row[0], email=row[1], role=row[2])


@app.route("/ping")
@login_required
def ping():
    host = request.args.get("host", "127.0.0.1")
    # R6: allow-list validation + argument list, no shell
    if not HOST_RE.match(host):
        abort(400)
    out = subprocess.run(["ping", "-c", "1", "-W", "2", host], capture_output=True,
                         text=True, timeout=5, shell=False)
    return "<pre>" + str(escape(out.stdout + out.stderr)) + "</pre>"


@app.route("/download")
def download():
    name = request.args.get("file", "welcome.txt")
    # R7: safe_join returns None on traversal; re-check containment after symlink resolution
    path = safe_join(FILES_DIR, name)
    if not path or not os.path.realpath(path).startswith(FILES_DIR + os.sep) or not os.path.isfile(path):
        abort(404)
    with open(path, "rb") as f:
        return f.read(), 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.route("/load_prefs")
def load_prefs():
    # R8: JSON instead of pickle; validate shape
    try:
        prefs = json.loads(base64.b64decode(request.cookies.get("prefs", ""), validate=True))
        if not isinstance(prefs, dict):
            raise ValueError
    except Exception:
        abort(400)
    return jsonify({k: str(v)[:100] for k, v in prefs.items()})


@app.route("/admin/delete_user", methods=["POST"])
@login_required
def delete_user():
    if session.get("role") != "admin":
        abort(403)
    require_csrf()                           # R9: CSRF token
    db = get_db()
    db.execute("DELETE FROM users WHERE id=?", (request.form["id"],))
    db.commit()
    return "Deleted"


@app.errorhandler(Exception)
def handle_error(e):
    # R10: no stack traces to clients
    if isinstance(e, HTTPException):
        return jsonify(error=e.name), e.code
    app.logger.exception("Unhandled error")
    return jsonify(error="Internal server error"), 500


if __name__ == "__main__":
    init_db()
    # R11: debug off, localhost by default (put behind a TLS reverse proxy)
    app.run(host="127.0.0.1", port=5000, debug=False)
