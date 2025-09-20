# OWASP Mini Vulnerability Scanner 🛡️

OWASP Mini Vulnerability Scanner is a lightweight web security analysis tool built with Python and Flask. It performs **non-destructive checks** inspired by the OWASP Top 10 and presents results in a clean, modern web interface with light/dark mode support.

---

## 🔎 Purpose
The scanner demonstrates how early detection of misconfigurations and weak practices can help secure web applications. It emphasizes **safety, privacy, and clarity**, providing actionable insights without altering the target system.

---

## ✅ Key Features
- **Security Headers Check** – Detects missing or misconfigured headers (CSP, HSTS, X-Frame-Options, etc.).  
- **Cookie Flag Analysis** – Highlights insecure cookies lacking `HttpOnly`, `Secure`, or `SameSite`.  
- **HTTPS Enforcement** – Identifies endpoints that fail to enforce TLS.  
- **Directory Listing Detection** – Flags exposed directory indexes.  
- **Reflected XSS Signatures** – Safe marker-based detection of reflected payloads.  
- **SQL Injection Error Detection** – Identifies database error messages from crafted inputs.  

---

## 🧩 Design Principles
- **Non-destructive scanning** – Read-only probes, no disruptive payloads.  
- **Privacy by design** – Sensitive data is never sent externally.  
- **Explainable output** – Every issue includes severity, affected URL, evidence, and recommended remediation.  

---

## 📊 Output
Findings are categorized by severity (**High / Medium / Low / Info**) and include:  
- Issue title and description  
- Affected URL  
- Evidence snippet (if present)  
- Remediation recommendation  

---

## ⚠️ Disclaimer
This project is intended **for educational use and authorized testing only**.  
Do not use it on systems without explicit permission.
