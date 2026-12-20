import json
import os
import re
import time

from flask import Flask, Response, render_template, request

app = Flask(__name__, static_folder="static", static_url_path="/static")
BUILD_TOKEN = os.environ["BUILD_TOKEN"]
API_PUBLIC_URL = os.environ.get("API_PUBLIC_URL", "")
API_PORT = os.environ.get("API_PORT", "10111")
LOG_PATH = os.environ.get("LOG_PATH", "/logs/requests.jsonl")

CLASSES = {
    "traversal": re.compile(r"(\.\./|%2e%2e|/etc/)", re.I),
    "xss": re.compile(r"(<script|onerror\s*=|javascript:)", re.I),
    "sqli": re.compile(r"('|%27|\bunion\b|\bselect\b)", re.I),
    "ssti": re.compile(r"(\{\{|\{%|%7b%7b)", re.I),
}

# Original (pre-bundle) sources shipped in the source map, as many real builds do.
SOURCES = {
    "src/config.js": "export const BUILD = 'hartwell-web-3.8.2';\n// build token (CI): %(token)s\nexport const API_VERSION = 'v1';\n",
    "src/api/customer.js": (
        "// customer endpoints\n"
        "export const customer = {\n"
        "  login:    (b) => post('/api/v1/auth/login', b),\n"
        "  register: (b) => post('/api/v1/auth/register', b),\n"
        "  me:       () => get('/api/v1/me'),\n"
        "  profile:  (b) => patch('/api/v1/profile', b),   // display_name, email, phone, daily_limit\n"
        "  accounts: () => get('/api/v1/accounts'),\n"
        "  statement:(id) => get(`/api/v1/accounts/${id}/statement`),\n"
        "  search:   (q) => get(`/api/v1/beneficiaries/search?q=${encodeURIComponent(q)}`),\n"
        "  transfer: (b) => post('/api/v1/transfers', b),\n"
        "  redeem:   (b) => post('/api/v1/vouchers/redeem', b),\n"
        "};\n"
    ),
    "src/api/teller.js": (
        "// Branch console. Not wired into the public build (feature flag TELLER_UI=false).\n"
        "// Requires staff role, an mfa-verified session and the X-Branch header for the home branch.\n"
        "export const teller = {\n"
        "  me:        () => get('/api/v1/teller/me', { 'X-Branch': BRANCH }),\n"
        "  reconcile: () => post('/api/v1/teller/reconcile', {}, { 'X-Branch': BRANCH }),\n"
        "  linkBank:  (b) => post('/api/v1/teller/link-bank', b, { 'X-Branch': BRANCH }),  // {url, method, headers, body}\n"
        "};\n"
        "// TODO: BRANCH comes from the session. Remove hard-coded fallback before release.\n"
    ),
}


@app.after_request
def log(resp):
    body = request.get_data(as_text=True)[:2000]
    probe = request.full_path + " " + body
    entry = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "svc": "web", "method": request.method, "path": request.full_path.rstrip("?")[:500],
        "status": resp.status_code, "ip": request.remote_addr,
        "xff": request.headers.get("X-Forwarded-For"), "body": body,
        "classes": [k for k, rx in CLASSES.items() if rx.search(probe)],
    }
    try:
        with open(LOG_PATH, "a") as fh:
            fh.write(json.dumps(entry) + "\n")
    except OSError:
        pass
    return resp


@app.get("/")
@app.get("/login")
@app.get("/register")
@app.get("/transfer")
@app.get("/payees")
@app.get("/offers")
@app.get("/profile")
@app.get("/statement/<account_id>")
def index(account_id=None):
    return render_template("index.html", api_url=API_PUBLIC_URL, api_port=API_PORT)


@app.get("/static/app.js.map")
def sourcemap():
    names = list(SOURCES)
    content = [SOURCES[n] % {"token": BUILD_TOKEN} if "%(token)s" in SOURCES[n] else SOURCES[n] for n in names]
    doc = {"version": 3, "file": "app.js", "sources": names, "sourcesContent": content, "names": [], "mappings": ""}
    return Response(json.dumps(doc), mimetype="application/json")


@app.get("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /static/app.js.map\n", mimetype="text/plain")
