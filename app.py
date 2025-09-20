from flask import Flask, render_template, request, jsonify
from scanner import scan_site

app = Flask(__name__)

@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")

@app.route("/scan", methods=["POST"])
def scan():
    target = request.form.get("target", "").strip()
    try:
        max_pages = int(request.form.get("max_pages", "5"))
    except:
        max_pages = 5

    options = {
        "check_headers": bool(request.form.get("check_headers")),
        "check_cookies": bool(request.form.get("check_cookies")),
        "check_https":   bool(request.form.get("check_https")),
        "check_dir":     bool(request.form.get("check_dir")),
        "test_xss":      bool(request.form.get("test_xss")),
        "test_sqli":     bool(request.form.get("test_sqli")),
    }

    if not target:
        return render_template("index.html", error="Please enter a target URL (e.g., https://example.com).")

    results = scan_site(target, max_pages=max_pages, options=options)
    return render_template("report.html", results=results, target=target, options=options)

@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json(force=True, silent=True) or {}
    target = data.get("target", "")
    max_pages = int(data.get("max_pages", 5))
    options = data.get("options", {})
    if not target:
        return jsonify({"error": "missing target"}), 400
    results = scan_site(target, max_pages=max_pages, options=options)
    return jsonify(results)

if __name__ == "__main__":
    # Local dev server
    app.run(host="127.0.0.1", port=5000, debug=True)
