import re, time
from collections import deque, defaultdict
from urllib.parse import urlparse, urljoin, parse_qs, urlencode

import requests
from bs4 import BeautifulSoup

UA = "MiniVulnScanner/1.0 (+educational; non-destructive)"
TIMEOUT = 8
MAX_BODY_BYTES = 800_000  # cap read size per page

SQLI_PAYLOADS = [
    "' OR '1'='1",
    "\" OR \"1\"=\"1",
    "' OR 1=1--",
    "\" OR 1=1--",
]
SQLI_ERROR_SIGNS = [
    "You have an error in your SQL syntax",
    "Warning: mysql_",
    "MySQL server version",
    "PostgreSQL query failed",
    "pg_query():",
    "PG::SyntaxError",
    "ORA-00933",
    "SQLite/JDBCDriver",
    "Unclosed quotation mark after the character string",
    "ODBC Drivers error",
]

XSS_PAYLOAD = '\"><svg onload=alert(1)>'

SEC_HEADERS = [
    "Content-Security-Policy",     # CSP
    "X-Frame-Options",             # clickjacking
    "X-Content-Type-Options",      # MIME sniffing
    "Referrer-Policy",
    "Permissions-Policy",
    "Strict-Transport-Security",   # HSTS (HTTPS only)
]

def same_origin(a, b):
    pa, pb = urlparse(a), urlparse(b)
    return pa.scheme in ("http","https") and pa.netloc == pb.netloc

def normalize(url):
    u = url.strip()
    if not urlparse(u).scheme:
        u = "http://" + u
    return u

def get(url):
    try:
        resp = requests.get(url, headers={"User-Agent": UA}, timeout=TIMEOUT, allow_redirects=True)
        content = (resp.text or "")[:MAX_BODY_BYTES]  # clip
        return resp, content
    except Exception:
        return None, ""

def extract_links(base_url, html):
    links = set()
    soup = BeautifulSoup(html, "html.parser")
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if href.startswith(("mailto:", "javascript:")):
            continue
        full = urljoin(base_url, href)
        if same_origin(base_url, full):
            links.add(full.split("#")[0])
    return links

def rec_for_header(h):
    if h == "Content-Security-Policy":
        return "Add a CSP (e.g., default-src 'self') to mitigate XSS/data injection."
    if h == "X-Frame-Options":
        return "Add X-Frame-Options: DENY (or SAMEORIGIN) to mitigate clickjacking."
    if h == "X-Content-Type-Options":
        return "Add X-Content-Type-Options: nosniff to prevent MIME sniffing."
    if h == "Referrer-Policy":
        return "Add Referrer-Policy: no-referrer or strict-origin-when-cross-origin."
    if h == "Permissions-Policy":
        return "Define Permissions-Policy (e.g., camera=(), geolocation=())."
    if h == "Strict-Transport-Security":
        return "Enable HSTS (e.g., max-age=15552000; includeSubDomains) on HTTPS."
    return "Add recommended value."

def check_security_headers(resp, url):
    issues = []
    headers = resp.headers or {}
    present = set(h for h in SEC_HEADERS if h in headers)
    missing = [h for h in SEC_HEADERS if h not in present]
    for h in missing:
        sev = "High" if h in ("Content-Security-Policy", "X-Frame-Options") else "Medium"
        if h == "Strict-Transport-Security" and not url.lower().startswith("https"):
            # HSTS only applies to HTTPS
            continue
        issues.append({
            "severity": sev,
            "title": f"Missing security header: {h}",
            "url": url,
            "evidence": "",
            "recommendation": rec_for_header(h),
        })
    return issues

def check_cookies(resp, url):
    issues = []
    set_cookie = resp.headers.get("Set-Cookie", "")
    if not set_cookie:
        return issues
    # naive split of multiple cookies (good enough for this project)
    cookies = [c.strip() for c in set_cookie.split(",") if "=" in c]
    for raw in cookies:
        name = raw.split("=",1)[0]
        flags = raw.lower()
        missing = []
        if "httponly" not in flags: missing.append("HttpOnly")
        if "secure" not in flags and url.lower().startswith("https"): missing.append("Secure")
        if "samesite" not in flags: missing.append("SameSite")
        if missing:
            issues.append({
                "severity": "Medium",
                "title": f"Cookie '{name}' missing flags: {', '.join(missing)}",
                "url": url,
                "evidence": raw[:180] + ("..." if len(raw)>180 else ""),
                "recommendation": "Set HttpOnly, Secure (for HTTPS), and SameSite (Lax/Strict) on session/auth cookies.",
            })
    return issues

def check_dir_listing(html, url):
    issues = []
    if re.search(r"<title>\s*Index of\s*/", html, re.IGNORECASE) or "Index of /" in html[:2000]:
        issues.append({
            "severity": "Medium",
            "title": "Directory listing is enabled",
            "url": url,
            "evidence": "Page looks like an auto-generated directory index.",
            "recommendation": "Disable directory listing (Apache: Options -Indexes, Nginx: autoindex off).",
        })
    return issues

def check_https(url):
    issues = []
    if not url.lower().startswith("https://"):
        issues.append({
            "severity": "Low",
            "title": "Site not using HTTPS",
            "url": url,
            "evidence": "",
            "recommendation": "Serve the site over HTTPS with a valid TLS certificate.",
        })
    return issues

def mutate_params(url, value):
    """Return list of URLs with each query param replaced by `value` once."""
    p = urlparse(url)
    if not p.query:
        return []
    qs = parse_qs(p.query, keep_blank_values=True)
    mutants = []
    for key in qs.keys():
        new_qs = qs.copy()
        new_qs[key] = [value]
        new_query = urlencode(new_qs, doseq=True)
        mutants.append(p._replace(query=new_query).geturl())
    return mutants

def test_reflected_xss(url):
    issues = []
    for murl in mutate_params(url, XSS_PAYLOAD):
        resp, body = get(murl)
        if not resp:
            continue
        if XSS_PAYLOAD in body:
            issues.append({
                "severity": "High",
                "title": "Possible Reflected XSS (payload reflected)",
                "url": murl,
                "evidence": "Payload string was reflected in response body.",
                "recommendation": "Contextual output encoding, input validation, and a strict CSP.",
            })
    return issues

def test_sqli(url):
    issues = []
    for payload in SQLI_PAYLOADS:
        for murl in mutate_params(url, payload):
            resp, body = get(murl)
            if not resp:
                continue
            low = body.lower()
            if any(sig.lower() in low for sig in SQLI_ERROR_SIGNS):
                issues.append({
                    "severity": "High",
                    "title": "Possible SQL Injection (error-based)",
                    "url": murl,
                    "evidence": "Database error signature found in response.",
                    "recommendation": "Use parameterized queries/ORM, validate inputs, suppress detailed DB errors.",
                })
    return issues

def scan_site(start_url, max_pages=5, options=None):
    options = options or {}
    start_url = normalize(start_url)

    visited = set()
    q = deque([start_url])
    issues = []

    pages_scanned = 0
    t0 = time.time()

    while q and pages_scanned < max_pages:
        url = q.popleft()
        if url in visited:
            continue
        visited.add(url)

        resp, body = get(url)
        if not resp:
            continue
        pages_scanned += 1

        # Passive checks
        if options.get("check_headers"): issues += check_security_headers(resp, url)
        if options.get("check_cookies"): issues += check_cookies(resp, url)
        if options.get("check_https"):   issues += check_https(url)
        if options.get("check_dir"):     issues += check_dir_listing(body, url)

        # Active (non-destructive) checks - only on URLs with query params to limit noise
        if options.get("test_xss") and urlparse(url).query:
            issues += test_reflected_xss(url)
        if options.get("test_sqli") and urlparse(url).query:
            issues += test_sqli(url)

        # Crawl more pages (same origin)
        for link in extract_links(url, body):
            if link not in visited and same_origin(start_url, link):
                q.append(link)

    # summarize counts
    counts = defaultdict(int)
    for item in issues:
        counts[item.get("severity", "Info")] += 1

    elapsed = round(time.time() - t0, 2)
    return {
        "summary": {
            "target": start_url,
            "pages_scanned": pages_scanned,
            "elapsed_seconds": elapsed,
            "counts": dict(counts)
        },
        "issues": issues
    }
