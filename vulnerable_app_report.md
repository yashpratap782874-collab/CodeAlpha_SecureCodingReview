# Secure Code Review Report
_Generated 2026-12-03 12:41_

- **Files scanned:** 1
- **Findings:** 17 (CRITICAL: 4, HIGH: 10, MEDIUM: 3, LOW: 0)
- **Overall risk:** CRITICAL - do not deploy

| # | Severity | Issue | File:Line | CWE |
|---|---|---|---|---|
| 1 | CRITICAL | SQL injection (string-built query) | `vulnerable_app.py:47` | CWE-89 |
| 2 | CRITICAL | SQL injection (string-built query) | `vulnerable_app.py:69` | CWE-89 |
| 3 | CRITICAL | OS command injection (shell=True / os.system) | `vulnerable_app.py:77` | CWE-78 |
| 4 | CRITICAL | Insecure deserialization | `vulnerable_app.py:93` | CWE-502 |
| 5 | HIGH | Hardcoded credential / secret | `vulnerable_app.py:15` | CWE-798 |
| 6 | HIGH | Hardcoded credential / secret | `vulnerable_app.py:16` | CWE-798 |
| 7 | HIGH | Weak hash algorithm (MD5 / SHA-1) | `vulnerable_app.py:36` | CWE-327 |
| 8 | HIGH | Weak hash algorithm (MD5 / SHA-1) | `vulnerable_app.py:44` | CWE-327 |
| 9 | HIGH | Unescaped HTML built from variables (XSS) | `vulnerable_app.py:63` | CWE-79 |
| 10 | HIGH | Object route with no visible authentication / ownership check (possible IDOR) | `vulnerable_app.py:66` | CWE-639 |
| 11 | HIGH | Unescaped HTML built from variables (XSS) | `vulnerable_app.py:78` | CWE-79 |
| 12 | HIGH | Possible path traversal on file access | `vulnerable_app.py:85` | CWE-22 |
| 13 | HIGH | Unescaped HTML built from variables (XSS) | `vulnerable_app.py:111` | CWE-79 |
| 14 | HIGH | Debug mode enabled | `vulnerable_app.py:117` | CWE-489 |
| 15 | MEDIUM | State-changing POST route without CSRF protection | `vulnerable_app.py:96` | CWE-352 |
| 16 | MEDIUM | Stack trace / internal error leaked to user | `vulnerable_app.py:111` | CWE-209 |
| 17 | MEDIUM | Service bound to all network interfaces | `vulnerable_app.py:117` | CWE-668 |

## Details

### 1. SQL injection (string-built query) (CRITICAL)
- **Location:** `samples/vulnerable_app.py` line 47
- **Code:** `query = ("SELECT id, username, role FROM users WHERE username = '" + username +`
- **Reference:** CWE-89, OWASP A03 Injection
- **Recommendation:** Use parameterised queries / prepared statements, e.g. cursor.execute('... WHERE id = ?', (uid,)). Never concatenate or format user input into SQL.

### 2. SQL injection (string-built query) (CRITICAL)
- **Location:** `samples/vulnerable_app.py` line 69
- **Code:** `row = get_db().execute("SELECT username, email, role FROM users WHERE id=%d" % uid).fetchone()`
- **Reference:** CWE-89, OWASP A03 Injection
- **Recommendation:** Use parameterised queries / prepared statements, e.g. cursor.execute('... WHERE id = ?', (uid,)). Never concatenate or format user input into SQL.

### 3. OS command injection (shell=True / os.system) (CRITICAL)
- **Location:** `samples/vulnerable_app.py` line 77
- **Code:** `out = subprocess.run("ping -c 1 " + host, shell=True, capture_output=True, text=True)`
- **Reference:** CWE-78, OWASP A03 Injection
- **Recommendation:** Avoid the shell. Use subprocess.run([...], shell=False) with an argument list, validate input against an allow-list, add a timeout.

### 4. Insecure deserialization (CRITICAL)
- **Location:** `samples/vulnerable_app.py` line 93
- **Code:** `return str(pickle.loads(data))`
- **Reference:** CWE-502, OWASP A08 Integrity Failures
- **Recommendation:** Never deserialize untrusted data with pickle/marshal/unserialize. Use JSON, yaml.safe_load, and sign data you must round-trip.

### 5. Hardcoded credential / secret (HIGH)
- **Location:** `samples/vulnerable_app.py` line 15
- **Code:** `app.secret_key = "supersecret123"                      # V1 hardcoded secret`
- **Reference:** CWE-798, OWASP A07 Auth Failures
- **Recommendation:** Load secrets from environment variables or a secrets manager. Rotate anything already committed to version control.

### 6. Hardcoded credential / secret (HIGH)
- **Location:** `samples/vulnerable_app.py` line 16
- **Code:** `ADMIN_PASSWORD = "admin123"                            # V1 hardcoded credential`
- **Reference:** CWE-798, OWASP A07 Auth Failures
- **Recommendation:** Load secrets from environment variables or a secrets manager. Rotate anything already committed to version control.

### 7. Weak hash algorithm (MD5 / SHA-1) (HIGH)
- **Location:** `samples/vulnerable_app.py` line 36
- **Code:** `(u, hashlib.md5(p.encode()).hexdigest(), e, r))`
- **Reference:** CWE-327, OWASP A02 Cryptographic Failures
- **Recommendation:** For passwords use bcrypt / scrypt / argon2 (e.g. werkzeug.security.generate_password_hash). Use SHA-256+ for integrity.

### 8. Weak hash algorithm (MD5 / SHA-1) (HIGH)
- **Location:** `samples/vulnerable_app.py` line 44
- **Code:** `password = hashlib.md5(request.form.get("password", "").encode()).hexdigest()`
- **Reference:** CWE-327, OWASP A02 Cryptographic Failures
- **Recommendation:** For passwords use bcrypt / scrypt / argon2 (e.g. werkzeug.security.generate_password_hash). Use SHA-256+ for integrity.

### 9. Unescaped HTML built from variables (XSS) (HIGH)
- **Location:** `samples/vulnerable_app.py` line 63
- **Code:** `return f"<h1>Results for {q}</h1>" + "<br>".join(r[0] for r in rows)`
- **Reference:** CWE-79, OWASP A03 Injection
- **Recommendation:** HTML-encode output (markupsafe.escape), use auto-escaping templates (Jinja2), and add a Content-Security-Policy header.

### 10. Object route with no visible authentication / ownership check (possible IDOR) (HIGH)
- **Location:** `samples/vulnerable_app.py` line 66
- **Code:** `@app.route("/user/<int:uid>")`
- **Reference:** CWE-639, OWASP A01 Broken Access Control
- **Recommendation:** Require login and verify the requesting user owns the object (or is admin) before returning it. Deny by default.

### 11. Unescaped HTML built from variables (XSS) (HIGH)
- **Location:** `samples/vulnerable_app.py` line 78
- **Code:** `return "<pre>" + out.stdout + out.stderr + "</pre>"`
- **Reference:** CWE-79, OWASP A03 Injection
- **Recommendation:** HTML-encode output (markupsafe.escape), use auto-escaping templates (Jinja2), and add a Content-Security-Policy header.

### 12. Possible path traversal on file access (HIGH)
- **Location:** `samples/vulnerable_app.py` line 85
- **Code:** `with open(os.path.join(FILES_DIR, name), "rb") as f:`
- **Reference:** CWE-22, OWASP A01 Broken Access Control
- **Recommendation:** Resolve the path (os.path.realpath), confirm it stays inside the allowed base directory, or serve files by ID. Use send_from_directory.

### 13. Unescaped HTML built from variables (XSS) (HIGH)
- **Location:** `samples/vulnerable_app.py` line 111
- **Code:** `return "<pre>" + traceback.format_exc() + "</pre>", 500`
- **Reference:** CWE-79, OWASP A03 Injection
- **Recommendation:** HTML-encode output (markupsafe.escape), use auto-escaping templates (Jinja2), and add a Content-Security-Policy header.

### 14. Debug mode enabled (HIGH)
- **Location:** `samples/vulnerable_app.py` line 117
- **Code:** `app.run(host="0.0.0.0", port=5000, debug=True)`
- **Reference:** CWE-489, OWASP A05 Misconfiguration
- **Recommendation:** Disable debug in production (debug=False); the Werkzeug/Django debugger can give remote code execution.

### 15. State-changing POST route without CSRF protection (MEDIUM)
- **Location:** `samples/vulnerable_app.py` line 96
- **Code:** `@app.route("/admin/delete_user", methods=["POST"])`
- **Reference:** CWE-352, OWASP A01 Broken Access Control
- **Recommendation:** Add a per-session CSRF token (Flask-WTF CSRFProtect or manual) and SameSite cookies.

### 16. Stack trace / internal error leaked to user (MEDIUM)
- **Location:** `samples/vulnerable_app.py` line 111
- **Code:** `return "<pre>" + traceback.format_exc() + "</pre>", 500`
- **Reference:** CWE-209, OWASP A05 Misconfiguration
- **Recommendation:** Log details server-side; return a generic error message to the client.

### 17. Service bound to all network interfaces (MEDIUM)
- **Location:** `samples/vulnerable_app.py` line 117
- **Code:** `app.run(host="0.0.0.0", port=5000, debug=True)`
- **Reference:** CWE-668, OWASP A05 Misconfiguration
- **Recommendation:** Bind to 127.0.0.1 and expose through a TLS reverse proxy / firewall unless public access is intended.
