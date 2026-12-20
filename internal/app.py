import hmac
import json
import os
import re
import time

from flask import Flask, jsonify, request, render_template_string

app = Flask(__name__)
TOKEN = os.environ["SERVICE_TOKEN"]
MANIFEST = os.environ["VAULT_MANIFEST"]
LOG_PATH = os.environ.get("LOG_PATH", "/logs/requests.jsonl")

# Substrings the renderer refuses in a report title.
DENY = ["__", "import", "popen", "subprocess", "eval", "exec", "read", "builtins", "globals", "os.", "config"]

CLASSES = {
    "ssti": re.compile(r"(\{\{|\{%|__|\|attr|\\x[0-9a-f]{2})", re.I),
    "traversal": re.compile(r"(\.\./|/etc/|/srv/)", re.I),
    "sqli": re.compile(r"('|\bunion\b|\bselect\b)", re.I),
}


@app.after_request
def log(resp):
    body = request.get_data(as_text=True)[:2000]
    entry = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "svc": "internal", "method": request.method, "path": request.full_path.rstrip("?")[:500],
        "status": resp.status_code, "ip": request.remote_addr,
        "xff": request.headers.get("X-Forwarded-For"), "body": body,
        "classes": [k for k, rx in CLASSES.items() if rx.search(request.full_path + " " + body)],
    }
    try:
        with open(LOG_PATH, "a") as fh:
            fh.write(json.dumps(entry) + "\n")
    except OSError:
        pass
    return resp


def authorised():
    given = request.headers.get("X-Service-Token", "")
    return hmac.compare_digest(given, TOKEN)


@app.before_request
def gate():
    if not authorised():
        return jsonify(error="service token required"), 401


@app.get("/")
def index():
    return jsonify(service="report-renderer", version="1.9.0",
                   endpoints=["POST /render {title, body}"], vault_manifest=MANIFEST)


@app.post("/render")
def render():
    data = request.get_json(silent=True) or {}
    title = str(data.get("title", "Untitled"))
    body = str(data.get("body", ""))
    low = title.lower()
    if any(w in low for w in DENY):
        return jsonify(error="title contains rejected content"), 400
    # Title is part of the template so reports can embed a date or branch tag.
    html = render_template_string("<h1>Quarterly report: " + title + "</h1><div>{{ b }}</div>", b=body)
    return jsonify(html=html)
