# Secure Coding Review Tool


A beginner-friendly static code review tool that checks source code for common security weaknesses. You can paste code, select a file, or scan a folder. The tool reports detected issues with their severity, line number, CWE/OWASP reference, and a suggested fix.

## Features

- Review pasted source code, individual files, or folders.
- Detect common security issues, including:
  - SQL injection
  - OS command injection
  - Dangerous use of `eval()` and `exec()`
  - Insecure deserialization
  - Cross-Site Scripting (XSS)
  - Path traversal
  - Hardcoded passwords and secrets
  - Weak hashing and cryptographic algorithms
  - Disabled TLS certificate verification
  - Debug mode and insecure server configuration
  - Insecure randomness and temporary files
  - Weak cookie settings and permissive CORS
  - Possible missing authorization and CSRF protection
- Classify findings as **Critical, High, Medium, or Low**.
- Display CWE and OWASP references with remediation suggestions.
- Generate Markdown reports.
- Includes vulnerable and fixed sample applications for testing.
- Provides a local browser interface and a standalone offline HTML version.

## Requirements

- Python 3.8 or later
- No third-party Python packages are required for the core reviewer.

## Project Structure

```text
CodeAlpha_SecureCodingReview_Tool/
├── secure_code_reviewer.py       # Main Python review engine
├── secure_code_reviewer.html     # Standalone offline reviewer
├── ui.html                       # Browser interface used by the Python server
├── samples/
│   ├── vulnerable_app.py         # Intentionally vulnerable test application
│   └── secure_app.py             # Improved example application
└── reports/
    ├── vulnerable_app_report.md  # Example report for vulnerable code
    └── secure_app_report.md      # Example report for the improved code
```

## How to Run

1. Extract the project ZIP file.
2. Open a terminal or command prompt.
3. Move into the project folder:

   ```bash
   cd CodeAlpha_SecureCodingReview_Tool
   ```

4. Start the reviewer:

   ```bash
   python secure_code_reviewer.py
   ```

5. Open the local page if it does not open automatically. Paste code, choose a file, or enter a file/folder path and run the review.

### Review a file from the terminal

```bash
python secure_code_reviewer.py samples/vulnerable_app.py
```

### Review a folder and save a Markdown report

```bash
python secure_code_reviewer.py src/ --md report.md
```

### Run in command-line menu mode

```bash
python secure_code_reviewer.py --cli
```

### Set a custom web server port

```bash
python secure_code_reviewer.py --port 9000
```

### Use the standalone offline page

Open `secure_code_reviewer.html` in a web browser. This page runs its built-in JavaScript-based pattern checks and does not require the Python web server.

## Sample Reports

The project includes two sample applications:

- `samples/vulnerable_app.py` demonstrates insecure coding patterns. Its included report records **17 findings**: 4 Critical, 10 High, and 3 Medium.
- `samples/secure_app.py` is the improved example. Its included report records **0 findings matched by the tool's rules**.

The reports are stored in the `reports/` folder.

## How It Works

1. The reviewer reads the supplied source code.
2. It checks code lines against a collection of regular-expression security rules. Comment lines are skipped.
3. Additional structural checks look for possible missing authorization and CSRF protections in route handlers.
4. Findings are de-duplicated and ordered by severity.
5. The result includes the issue name, line number, severity, CWE/OWASP mapping, and a recommended correction.

## Limitations

This is a pattern-based static analysis project, not a complete security scanner. It may produce false positives and can miss vulnerabilities that depend on program flow, runtime behavior, configuration, or business logic. Review each finding manually and test applications separately. The standalone HTML page uses its own JavaScript rule set, so its results may differ from the Python engine.

## Disclaimer

This project is intended for educational purposes and secure-coding practice. The `vulnerable_app.py` sample intentionally contains insecure code. Do not deploy it or use it with real user data.
