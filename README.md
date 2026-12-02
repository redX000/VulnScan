# 🕷️ VulnScan

![Python](https://img.shields.io/badge/Python-3.7+-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

**Web Vulnerability Scanner** — Detect XSS, SQL Injection, LFI, missing security headers, and SSL misconfigurations.

> **Also in redx.** This tool has been ported into **redx** (private repository, in development) — a local security toolkit with a web UI — as its **Web Vuln Scanner** module, where active probing is gated behind an explicit authorization confirmation.

## 🔥 Features

- 💉 **SQL Injection** — Error-based detection with 9 payloads across MySQL, PostgreSQL, Oracle, SQLite
- ⚡ **XSS (Cross-Site Scripting)** — Reflected XSS testing with 8 payloads including SSTI detection
- 📂 **Local File Inclusion** — Path traversal with encoding bypass techniques
- 🔒 **Security Headers Audit** — CSP, HSTS, X-Frame-Options, and more
- 🔐 **SSL/TLS Analysis** — Weak protocol and expired certificate detection
- 🕸️ **Auto Form Crawling** — Automatic form discovery and parameter testing
- 📊 **JSON Export** — Machine-readable output for CI/CD integration
- 🚫 **Zero Dependencies** — Pure Python stdlib

## 🚀 Usage

```bash
# Full scan of your own lab web app (e.g. DVWA or OWASP Juice Shop on localhost)
vulnscan http://127.0.0.1:8080

# Specific tests
vulnscan http://127.0.0.1:8080 --xss
vulnscan http://127.0.0.1:8080 --sqli
vulnscan http://127.0.0.1:8080 --headers
vulnscan http://127.0.0.1:8080 --lfi

# With URL parameters
vulnscan "http://127.0.0.1:8080/search?q=test&id=1" --full

# JSON output
vulnscan http://127.0.0.1:8080 --json -o results.json
```

## ⚖️ Responsible use

This is an **independent learning project** for authorised security testing, education and defensive research.

- **What it does:** it sends test requests (XSS/SQLi/LFI payloads) to a web application.
- Use it **only** on systems, networks, domains or data that you own or have **explicit written permission** to test.
- Unauthorised access to or interference with computer systems is a criminal offence — in the UK under the **Computer Misuse Act 1990**, and under equivalent laws elsewhere.
- Examples in this README use local lab addresses or documentation-reserved names; replace them only with targets that are in scope for you.
- Provided "as is", without warranty (see LICENSE). The author accepts no responsibility for misuse.

## 🧪 Project status

- Learning project, not a production security product; results need manual verification.
- No automated test suite yet.
- Independent work — not part of assessed university coursework.

## 📄 License

MIT — [@redX000](https://github.com/redX000)
