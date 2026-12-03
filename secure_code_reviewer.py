#!/usr/bin/env python3
"""
Secure Code Reviewer  -  CodeAlpha Cyber Security Internship (Task 3)

Static security review tool. Give it a file, a folder, or paste code and it
reports vulnerabilities with line numbers, severity, CWE / OWASP mapping and
a recommended fix.

Usage:
    python secure_code_reviewer.py                 # interactive menu
    python secure_code_reviewer.py app.py          # review a file
    python secure_code_reviewer.py src/ --md r.md  # review a folder, save report
"""
import argparse
import os
import re
import sys
from collections import Counter
from datetime import datetime

SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
SEV_COLOR = {"CRITICAL": "\033[1;31m", "HIGH": "\033[31m", "MEDIUM": "\033[33m", "LOW": "\033[36m"}
RESET, BOLD, DIM = "\033[0m", "\033[1m", "\033[2m"
USE_COLOR = sys.stdout.isatty()

EXTENSIONS = (".py", ".js", ".ts", ".jsx", ".php", ".java", ".rb", ".go", ".cs", ".c", ".cpp")

# (title, severity, regex, CWE, OWASP, recommendation)
RULES = [
    ("SQL injection (string-built query)", "CRITICAL",
     r"""(?i)(select|insert|update|delete)\b[^\n]*["']\s*(\+|%\s*\w)|(?i:(select|insert|update|delete)\b)[^\n]*f["'][^\n]*\{""",
     "CWE-89", "A03 Injection",
     "Use parameterised queries / prepared statements, e.g. cursor.execute('... WHERE id = ?', (uid,)). Never concatenate or format user input into SQL."),
    ("SQL injection (user input in query call)", "CRITICAL",
     r"""(?i)(execute|query|mysql_query|mysqli_query)\s*\([^\n]*(["']\s*\+\s*\w|\$_(GET|POST|REQUEST)|\.format\()""",
     "CWE-89", "A03 Injection",
     "Pass user data as bound parameters, not as part of the SQL string."),
    ("OS command injection (shell=True / os.system)", "CRITICAL",
     r"""shell\s*=\s*True|\bos\.(system|popen)\s*\(|Runtime\.getRuntime\(\)\.exec|child_process\.exec\(|\b(shell_exec|passthru)\s*\(""",
     "CWE-78", "A03 Injection",
     "Avoid the shell. Use subprocess.run([...], shell=False) with an argument list, validate input against an allow-list, add a timeout."),
    ("Dangerous dynamic code execution (eval / exec)", "CRITICAL",
     r"""(?<![\w.])(eval|exec)\s*\(""",
     "CWE-95", "A03 Injection",
     "Remove eval/exec. Use ast.literal_eval, json.loads, or a lookup table of allowed operations."),
    ("Insecure deserialization", "CRITICAL",
     r"""\b(pickle|cPickle|marshal|dill)\.loads?\s*\(|\byaml\.load\s*\((?![^\n]*SafeLoader)|\bunserialize\s*\(|ObjectInputStream""",
     "CWE-502", "A08 Integrity Failures",
     "Never deserialize untrusted data with pickle/marshal/unserialize. Use JSON, yaml.safe_load, and sign data you must round-trip."),
    ("Debug mode enabled", "HIGH",
     r"""\bdebug\s*=\s*True|app\.debug\s*=\s*True|DEBUG\s*=\s*True""",
     "CWE-489", "A05 Misconfiguration",
     "Disable debug in production (debug=False); the Werkzeug/Django debugger can give remote code execution."),
    ("Hardcoded credential / secret", "HIGH",
     r"""(?i)(password|passwd|pwd|secret|api[_-]?key|token|private[_-]?key)\w*\s*[:=]\s*["'][^"'\s]{4,}["']""",
     "CWE-798", "A07 Auth Failures",
     "Load secrets from environment variables or a secrets manager. Rotate anything already committed to version control."),
    ("Weak hash algorithm (MD5 / SHA-1)", "HIGH",
     r"""(?i)hashlib\.(md5|sha1)\b|MessageDigest\.getInstance\(\s*["'](MD5|SHA-?1)|\bmd5\s*\(|createHash\(\s*["'](md5|sha1)""",
     "CWE-327", "A02 Cryptographic Failures",
     "For passwords use bcrypt / scrypt / argon2 (e.g. werkzeug.security.generate_password_hash). Use SHA-256+ for integrity."),
    ("Weak / broken cipher or mode", "HIGH",
     r"""(?i)\b(DES|RC4|Blowfish)\b|MODE_ECB|AES/ECB""",
     "CWE-327", "A02 Cryptographic Failures",
     "Use AES-GCM or ChaCha20-Poly1305 from a vetted library."),
    ("TLS certificate verification disabled", "HIGH",
     r"""verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CERT_NONE|InsecureSkipVerify\s*:\s*true""",
     "CWE-295", "A02 Cryptographic Failures",
     "Keep certificate verification on; fix the trust store instead of disabling checks."),
    ("Possible path traversal on file access", "HIGH",
     r"""open\s*\(\s*os\.path\.join\(|send_file\s*\(|readFile(Sync)?\s*\([^\n]*(req\.|params)|file_get_contents\s*\([^\n]*\$_(GET|POST)""",
     "CWE-22", "A01 Broken Access Control",
     "Resolve the path (os.path.realpath), confirm it stays inside the allowed base directory, or serve files by ID. Use send_from_directory."),
    ("Unescaped HTML built from variables (XSS)", "HIGH",
     r"""f["'][^"'\n]*<\w+[^"'\n]*\{(?!\s*(escape|html\.escape)\()|["']<\w+>["']\s*\+(?!\s*(str\()?escape\()\s*\S""",
     "CWE-79", "A03 Injection",
     "HTML-encode output (markupsafe.escape), use auto-escaping templates (Jinja2), and add a Content-Security-Policy header."),
    ("XSS-prone API (innerHTML / template_string / |safe)", "HIGH",
     r"""\.innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML|render_template_string\s*\(|\|\s*safe\b|\bMarkup\s*\(|echo\s+\$_(GET|POST|REQUEST)""",
     "CWE-79", "A03 Injection",
     "Use textContent / auto-escaped templates. Only mark content safe after sanitising with a vetted library."),
    ("Stack trace / internal error leaked to user", "MEDIUM",
     r"""traceback\.(format_exc|print_exc)\s*\(|printStackTrace\s*\(|display_errors\s*=\s*(On|1)""",
     "CWE-209", "A05 Misconfiguration",
     "Log details server-side; return a generic error message to the client."),
    ("Service bound to all network interfaces", "MEDIUM",
     r"""host\s*=\s*["']0\.0\.0\.0["']|["']0\.0\.0\.0["']\s*,""",
     "CWE-668", "A05 Misconfiguration",
     "Bind to 127.0.0.1 and expose through a TLS reverse proxy / firewall unless public access is intended."),
    ("Insecure randomness for security use", "MEDIUM",
     r"""\brandom\.(random|randint|choice|choices)\s*\(|Math\.random\s*\(|\brand\s*\(""",
     "CWE-338", "A02 Cryptographic Failures",
     "For tokens, passwords, IDs or OTPs use the secrets module / crypto.randomBytes."),
    ("Insecure temporary file", "MEDIUM",
     r"""tempfile\.mktemp\s*\(""",
     "CWE-377", "A01 Broken Access Control",
     "Use tempfile.NamedTemporaryFile or mkstemp."),
    ("HTTP request without timeout", "LOW",
     r"""requests\.(get|post|put|delete|patch|head)\s*\((?![^\n]*timeout)""",
     "CWE-400", "A05 Misconfiguration",
     "Always pass timeout=... to avoid hanging workers / DoS."),
    ("Empty exception handler swallows errors", "LOW",
     r"""except[^\n:]*:\s*pass\b|catch\s*\([^)]*\)\s*\{\s*\}""",
     "CWE-390", "A09 Logging Failures",
     "Handle or log exceptions; never silently ignore them."),
    ("Overly permissive CORS", "MEDIUM",
     r"""(?i)Access-Control-Allow-Origin["']?\s*[:,]\s*["']?\*|origins\s*=\s*["']\*["']""",
     "CWE-942", "A05 Misconfiguration",
     "Restrict allowed origins to a specific allow-list."),
    ("Cookie / session flag disabled", "MEDIUM",
     r"""(?i)SESSION_COOKIE_(SECURE|HTTPONLY)\s*=\s*False|httponly\s*[:=]\s*(false|False)|secure\s*[:=]\s*(false|False)""",
     "CWE-614", "A05 Misconfiguration",
     "Set Secure, HttpOnly and SameSite on session cookies."),
]

COMPILED = [(t, s, re.compile(p), c, o, f) for t, s, p, c, o, f in RULES]
COMMENT = re.compile(r"^\s*(#|//|\*|/\*)")
SAFE_HINT = re.compile(r"os\.environ|getenv|process\.env|config\[")


def structural_checks(lines):
    """Multi-line heuristics regexes can't express."""
    out = []
    for i, line in enumerate(lines):
        if COMMENT.match(line) or not re.search(r"@\w+\.route\(|@router\.", line):
            continue
        # body = lines up to the next route decorator, comments removed
        body = []
        for nxt in lines[i + 1:i + 40]:
            if re.search(r"@\w+\.route\(|@router\.", nxt):
                break
            if not COMMENT.match(nxt):
                body.append(nxt)
        window = "\n".join(body)
        # Missing authentication / authorisation on parameterised object routes
        if re.search(r"<(int:|string:)?\w+>", line) and not re.search(
                r"login_required|session|current_user|abort\(40[13]|jwt_required|permission|Depends\(", window):
            out.append((i + 1, "Object route with no visible authentication / ownership check (possible IDOR)",
                        "HIGH", "CWE-639", "A01 Broken Access Control",
                        "Require login and verify the requesting user owns the object (or is admin) before returning it. Deny by default."))
        # State-changing POST route with no CSRF token
        if re.search(r"methods\s*=\s*\[[^\]]*POST", line) and re.search(
                r"(?i)delete|admin|update|change|transfer|remove|password", line) \
                and not re.search(r"(?i)csrf", window):
            out.append((i + 1, "State-changing POST route without CSRF protection", "MEDIUM", "CWE-352",
                        "A01 Broken Access Control",
                        "Add a per-session CSRF token (Flask-WTF CSRFProtect or manual) and SameSite cookies."))
    return out


def review_text(text, filename="<pasted>"):
    lines = text.splitlines()
    findings = []
    for n, line in enumerate(lines, 1):
        if COMMENT.match(line):
            continue
        for title, sev, rx, cwe, owasp, fix in COMPILED:
            if rx.search(line):
                if title.startswith("Hardcoded") and SAFE_HINT.search(line):
                    continue
                findings.append(dict(file=filename, line=n, title=title, severity=sev, cwe=cwe,
                                     owasp=owasp, fix=fix, code=line.strip()[:110]))
    for n, title, sev, cwe, owasp, fix in structural_checks(lines):
        findings.append(dict(file=filename, line=n, title=title, severity=sev, cwe=cwe, owasp=owasp,
                             fix=fix, code=lines[n - 1].strip()[:110]))
    # de-duplicate (same line + same title) and sort
    seen, uniq = set(), []
    for f in findings:
        k = (f["file"], f["line"], f["title"])
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    uniq.sort(key=lambda f: (-SEV_ORDER[f["severity"]], f["file"], f["line"]))
    return uniq


def review_path(path):
    targets = []
    if os.path.isdir(path):
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__", "venv", ".venv")]
            targets += [os.path.join(root, f) for f in files if f.endswith(EXTENSIONS)]
    elif os.path.isfile(path):
        targets = [path]
    else:
        raise FileNotFoundError(path)
    allf = []
    for t in targets:
        with open(t, "r", encoding="utf-8", errors="replace") as fh:
            allf += review_text(fh.read(), t)
    allf.sort(key=lambda f: (-SEV_ORDER[f["severity"]], f["file"], f["line"]))
    return allf, len(targets)


def c(text, code):
    return f"{code}{text}{RESET}" if USE_COLOR else text


def risk_rating(counts):
    score = sum(SEV_ORDER[s] * n for s, n in counts.items())
    if counts.get("CRITICAL"):
        return "CRITICAL - do not deploy", score
    if counts.get("HIGH"):
        return "HIGH - fix before release", score
    if counts.get("MEDIUM"):
        return "MEDIUM - plan fixes", score
    if counts.get("LOW"):
        return "LOW - minor hardening", score
    return "CLEAN - no issues matched by the rules", score


def print_report(findings, files_scanned):
    print()
    print(c("=" * 78, BOLD))
    print(c(" SECURE CODE REVIEW REPORT", BOLD), DIM + datetime.now().strftime("%Y-%m-%d %H:%M") + RESET if USE_COLOR else "")
    print(c("=" * 78, BOLD))
    for i, f in enumerate(findings, 1):
        print(f"\n[{i}] {c(f['severity'], SEV_COLOR[f['severity']])}  {f['title']}")
        print(f"    File : {f['file']}   Line: {f['line']}")
        print(f"    Code : {f['code']}")
        print(f"    Ref  : {f['cwe']} | OWASP {f['owasp']}")
        print(f"    Fix  : {f['fix']}")
    counts = Counter(f["severity"] for f in findings)
    rating, score = risk_rating(counts)
    print("\n" + "-" * 78)
    print(f" Files scanned : {files_scanned}")
    print(f" Findings      : {len(findings)}  (" + ", ".join(f"{s}: {counts.get(s, 0)}" for s in SEV_ORDER) + ")")
    print(f" Overall risk  : {rating}")
    print("-" * 78)
    if findings:
        print(" Note: automated rules can miss logic flaws and may flag false positives -")
        print(" confirm each finding manually.")


def markdown_report(findings, files_scanned):
    counts = Counter(f["severity"] for f in findings)
    rating, _ = risk_rating(counts)
    md = [f"# Secure Code Review Report", f"_Generated {datetime.now():%Y-%m-%d %H:%M}_\n",
          f"- **Files scanned:** {files_scanned}",
          f"- **Findings:** {len(findings)} (" + ", ".join(f"{s}: {counts.get(s, 0)}" for s in SEV_ORDER) + ")",
          f"- **Overall risk:** {rating}\n",
          "| # | Severity | Issue | File:Line | CWE |", "|---|---|---|---|---|"]
    for i, f in enumerate(findings, 1):
        md.append(f"| {i} | {f['severity']} | {f['title']} | `{os.path.basename(f['file'])}:{f['line']}` | {f['cwe']} |")
    md.append("\n## Details\n")
    for i, f in enumerate(findings, 1):
        md += [f"### {i}. {f['title']} ({f['severity']})",
               f"- **Location:** `{f['file']}` line {f['line']}",
               f"- **Code:** `{f['code']}`",
               f"- **Reference:** {f['cwe']}, OWASP {f['owasp']}",
               f"- **Recommendation:** {f['fix']}\n"]
    return "\n".join(md)


def read_pasted_code():
    print("Paste your code below. Type END on a new line when finished:")
    buf = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line.strip() == "END":
            break
        buf.append(line)
    return "\n".join(buf)


def maybe_save(findings, n):
    ans = input("\nSave report as Markdown file? (y/N): ").strip().lower()
    if ans == "y":
        name = input("File name [review_report.md]: ").strip() or "review_report.md"
        with open(name, "w", encoding="utf-8") as fh:
            fh.write(markdown_report(findings, n))
        print(f"Saved -> {name}")


def interactive():
    print(c("\n  SECURE CODE REVIEWER  (CodeAlpha Task 3)", BOLD))
    while True:
        print("\n  1) Review a file or folder")
        print("  2) Paste code and review it")
        print("  3) Exit")
        try:
            choice = input("\nChoose [1-3]: ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nBye!")
            return
        if choice == "1":
            print("  Examples:  samples\\vulnerable_app.py   |   C:\\Users\\you\\project\\app.py   |   .  (current folder)")
            path = input("Enter file or folder path (blank = go back): ").strip().strip('"').strip("'")
            if not path:
                print("No path entered - going back to the menu.")
                continue
            try:
                findings, n = review_path(path)
            except FileNotFoundError:
                print(f"Path not found: {path}")
                print("Tip: the file must exist. Try  samples\\vulnerable_app.py  (comes with this tool).")
                continue
            if n == 0:
                print("No supported source files found there (.py .js .php .java ...).")
                continue
            print_report(findings, n)
            open_html(findings, n)
            maybe_save(findings, n)
        elif choice == "2":
            code = read_pasted_code()
            if not code.strip():
                print("No code received.")
                continue
            findings = review_text(code)
            print_report(findings, 1)
            open_html(findings, 1)
            maybe_save(findings, 1)
        elif choice == "3":
            print("Bye!")
            return
        else:
            print("Invalid choice.")



# ----------------------------- HTML / browser output -----------------------------
import json
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))


def ui_html(data=None):
    with open(os.path.join(HERE, "ui.html"), "r", encoding="utf-8") as fh:
        page = fh.read()
    payload = json.dumps(data).replace("</", "<\\/") if data else "null"
    return page.replace("null/*__DATA__*/", payload)


def open_html(findings, files_scanned, title="Review result"):
    """Write a static HTML report and open it in the default browser."""
    out_dir = os.path.join(HERE, "reports")
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "last_report.html")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(ui_html({"findings": findings, "files": files_scanned, "title": title}))
    print(f"\nHTML report -> {path}")
    if not NO_BROWSER:
        webbrowser.open("file:///" + path.replace("\\", "/"))
    return path


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _local(self):
        return self.headers.get("Host", "").split(":")[0] in ("127.0.0.1", "localhost")

    def do_GET(self):
        if self.path in ("/", "/index.html") and self._local():
            self._send(200, ui_html(), "text/html")
        else:
            self._send(404, json.dumps({"error": "Not found"}))

    def do_POST(self):
        if self.path != "/api/review" or not self._local() or self.headers.get("X-Reviewer") != "1":
            return self._send(403, json.dumps({"error": "Forbidden"}))
        try:
            n = int(self.headers.get("Content-Length", 0))
            if n > 2_000_000:
                return self._send(413, json.dumps({"error": "Code too large (max 2 MB)"}))
            req = json.loads(self.rfile.read(n) or b"{}")
            if "code" in req:
                findings, files = review_text(str(req["code"])), 1
            elif "path" in req:
                findings, files = review_path(str(req["path"]))
            else:
                return self._send(400, json.dumps({"error": "Send 'code' or 'path'"}))
            self._send(200, json.dumps({"findings": findings, "files": files}))
        except FileNotFoundError:
            self._send(404, json.dumps({"error": "Path not found. Check the file or folder name."}))
        except Exception as e:  # never leak a traceback to the page
            self._send(400, json.dumps({"error": "Could not review that input"}))


def serve(port=8000):
    server = None
    for p in range(port, port + 10):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", p), Handler)   # localhost only
            break
        except OSError:
            continue
    if not server:
        print("No free port found (tried %d-%d)." % (port, port + 9))
        return 1
    url = "http://127.0.0.1:%d/" % server.server_address[1]
    print(c("\n  SECURE CODE REVIEWER - web mode", BOLD))
    print("  Open this page:  " + url)
    print("  Paste code there and the review appears instantly.  Press Ctrl+C here to stop.\n")
    if not NO_BROWSER:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    return 0


NO_BROWSER = False


def main():
    global NO_BROWSER
    ap = argparse.ArgumentParser(description="Static secure-code review tool (terminal + browser)")
    ap.add_argument("path", nargs="?", help="file or folder to review (omit to open the web page)")
    ap.add_argument("--cli", action="store_true", help="use the terminal menu instead of the web page")
    ap.add_argument("--no-browser", action="store_true", help="do not auto-open the browser")
    ap.add_argument("--port", type=int, default=8000, help="port for web mode (default 8000)")
    ap.add_argument("--md", metavar="FILE", help="also save a Markdown report")
    ap.add_argument("--fail-on", choices=list(SEV_ORDER), help="exit 1 if a finding at/above this severity exists (CI use)")
    a = ap.parse_args()
    NO_BROWSER = a.no_browser
    if not a.path:
        if a.cli:
            try:
                interactive()
            except (KeyboardInterrupt, EOFError):
                print("\nBye!")
            return 0
        return serve(a.port)
    try:
        findings, n = review_path(a.path)
    except FileNotFoundError:
        print(f"Path not found: {a.path}")
        print("Tip: pass a real file/folder, e.g.  python secure_code_reviewer.py samples\\vulnerable_app.py")
        return 2
    print_report(findings, n)
    open_html(findings, n, "Review: " + a.path)
    if a.md:
        with open(a.md, "w", encoding="utf-8") as fh:
            fh.write(markdown_report(findings, n))
        print(f"Markdown report saved -> {a.md}")
    if a.fail_on and any(SEV_ORDER[f["severity"]] >= SEV_ORDER[a.fail_on] for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
