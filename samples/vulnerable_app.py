"""
Target application for the secure coding review.
INTENTIONALLY VULNERABLE - for education only. Never deploy.
"""
import hashlib
import os
import pickle
import base64
import sqlite3
import subprocess

from flask import Flask, request, session

app = Flask(__name__)
app.secret_key = "supersecret123"                      # V1 hardcoded secret
ADMIN_PASSWORD = "admin123"                            # V1 hardcoded credential
DB = os.environ.get("DB_PATH", "vuln.db")
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FILES_DIR = os.path.join(BASE_DIR, "..", "files")


def get_db():
    return sqlite3.connect(DB)


def init_db():
    db = get_db()
    db.execute("DROP TABLE IF EXISTS users")
    db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, "
               "password TEXT, email TEXT, role TEXT)")
    # V3: MD5 unsalted password hashing
    for u, p, e, r in [("admin", ADMIN_PASSWORD, "admin@corp.test", "admin"),
                       ("alice", "alicepw", "alice@corp.test", "user"),
                       ("bob", "bobpw", "bob@corp.test", "user")]:
        db.execute("INSERT INTO users (username,password,email,role) VALUES (?,?,?,?)",
                   (u, hashlib.md5(p.encode()).hexdigest(), e, r))
    db.commit()
    db.close()


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = hashlib.md5(request.form.get("password", "").encode()).hexdigest()
    db = get_db()
    # V2: SQL injection via string concatenation
    query = ("SELECT id, username, role FROM users WHERE username = '" + username +
             "' AND password = '" + password + "'")
    row = db.execute(query).fetchone()
    if row:
        session["uid"], session["user"], session["role"] = row
        return "Welcome " + row[1]
    return "Invalid credentials", 401


@app.route("/search")
def search():
    q = request.args.get("q", "")
    db = get_db()
    # V2: SQL injection
    rows = db.execute(f"SELECT username FROM users WHERE username LIKE '%{q}%'").fetchall()
    # V4: reflected XSS - user input echoed unescaped
    return f"<h1>Results for {q}</h1>" + "<br>".join(r[0] for r in rows)


@app.route("/user/<int:uid>")
def profile(uid):
    # V5: IDOR / broken access control - no check that uid belongs to session user
    row = get_db().execute("SELECT username, email, role FROM users WHERE id=%d" % uid).fetchone()
    return str(row) if row else ("Not found", 404)


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # V6: OS command injection (shell=True + user input)
    out = subprocess.run("ping -c 1 " + host, shell=True, capture_output=True, text=True)
    return "<pre>" + out.stdout + out.stderr + "</pre>"


@app.route("/download")
def download():
    name = request.args.get("file", "welcome.txt")
    # V7: path traversal - no normalisation or containment check
    with open(os.path.join(FILES_DIR, name), "rb") as f:
        return f.read()


@app.route("/load_prefs")
def load_prefs():
    # V8: insecure deserialization of attacker-controlled data
    data = base64.b64decode(request.cookies.get("prefs", ""))
    return str(pickle.loads(data))


@app.route("/admin/delete_user", methods=["POST"])
def delete_user():
    # V9: no CSRF protection on a state-changing admin action
    if session.get("role") != "admin":
        return "Forbidden", 403
    db = get_db()
    db.execute("DELETE FROM users WHERE id=?", (request.form["id"],))
    db.commit()
    return "Deleted"


@app.errorhandler(Exception)
def handle_error(e):
    # V10: verbose error disclosure
    import traceback
    return "<pre>" + traceback.format_exc() + "</pre>", 500


if __name__ == "__main__":
    init_db()
    # V11: debug mode (Werkzeug console = RCE) exposed on all interfaces
    app.run(host="0.0.0.0", port=5000, debug=True)
