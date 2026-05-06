"""QSentinel GUI — Flask web interface."""

import json
import queue
import threading
import time
import webbrowser
from pathlib import Path

from flask import Flask, Response, jsonify, render_template, request, stream_with_context

from qsentinel.models import ScanReport, Severity
from qsentinel.reporter import html_report, markdown_report
from qsentinel.scanner import code_scanner, network_scanner

app = Flask(__name__, template_folder="templates")
app.config["SECRET_KEY"] = "qsentinel-local"

# In-memory last report (single user, local tool)
_last_report: ScanReport | None = None
_scan_lock = threading.Lock()


# ── Routes ──────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan/code", methods=["POST"])
def scan_code():
    data = request.get_json(force=True)
    path = data.get("path", "").strip()
    if not path:
        return jsonify({"error": "path required"}), 400
    if not Path(path).exists():
        return jsonify({"error": f"path not found: {path}"}), 400

    def generate():
        global _last_report
        yield _sse("status", {"msg": "Scanning...", "phase": "start"})
        try:
            report = code_scanner.scan_path(path)
            with _scan_lock:
                _last_report = report

            for i, f in enumerate(report.findings):
                yield _sse("finding", {**f.to_dict(), "index": i})
                time.sleep(0.04)  # stagger for animation

            yield _sse("status", {
                "msg": "Done",
                "phase": "done",
                "summary": report.by_severity(),
                "total": len(report.findings),
                "files": report.files_scanned,
                "hosts": report.hosts_scanned,
            })
        except Exception as e:
            yield _sse("error", {"msg": str(e)})

    return Response(stream_with_context(generate()),
                    mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/api/scan/net", methods=["POST"])
def scan_net():
    data = request.get_json(force=True)
    hosts = [h.strip() for h in data.get("hosts", "").split("\n") if h.strip()]
    if not hosts:
        return jsonify({"error": "at least one host required"}), 400

    def generate():
        global _last_report
        yield _sse("status", {"msg": f"Probing {len(hosts)} host(s)...", "phase": "start"})
        try:
            report = network_scanner.scan_hosts(hosts)
            with _scan_lock:
                _last_report = report

            for i, f in enumerate(report.findings):
                yield _sse("finding", {**f.to_dict(), "index": i})
                time.sleep(0.06)

            yield _sse("status", {
                "msg": "Done",
                "phase": "done",
                "summary": report.by_severity(),
                "total": len(report.findings),
                "files": report.files_scanned,
                "hosts": report.hosts_scanned,
            })
        except Exception as e:
            yield _sse("error", {"msg": str(e)})

    return Response(stream_with_context(generate()),
                    mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/api/report/<fmt>")
def download_report(fmt: str):
    global _last_report
    if _last_report is None:
        return jsonify({"error": "no scan results yet"}), 404

    if fmt == "md":
        content = markdown_report.render(_last_report)
        mime = "text/markdown"
        filename = "qsentinel_report.md"
    elif fmt == "html":
        content = html_report.render(_last_report)
        mime = "text/html"
        filename = "qsentinel_report.html"
    elif fmt == "json":
        content = json.dumps({
            "target": _last_report.target,
            "files_scanned": _last_report.files_scanned,
            "hosts_scanned": _last_report.hosts_scanned,
            "summary": _last_report.by_severity(),
            "findings": [f.to_dict() for f in _last_report.findings],
        }, indent=2)
        mime = "application/json"
        filename = "qsentinel_report.json"
    else:
        return jsonify({"error": "unknown format"}), 400

    return Response(
        content.encode("utf-8"),
        mimetype=mime,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ── Screenshot save (used by docs capture script) ───────────────────────────

@app.route("/api/save-png", methods=["POST"])
def save_png():
    import base64
    data = request.get_json(force=True)
    b64 = data.get("png", "")
    filename = data.get("filename", "screenshot.png")
    if "," in b64:
        b64 = b64.split(",", 1)[1]
    out_dir = Path(__file__).resolve().parent.parent.parent / "docs" / "screenshots"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / filename).write_bytes(base64.b64decode(b64))
    return jsonify({"saved": str(out_dir / filename)})


# ── Helpers ─────────────────────────────────────────────────────────────────

def _sse(event: str, data: dict) -> str:
    return f"event: {event}\ndata: {json.dumps(data)}\n\n"


# ── Launch ───────────────────────────────────────────────────────────────────

def run(port: int = 7474, open_browser: bool = True):
    url = f"http://127.0.0.1:{port}"
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    print(f"\n  QSentinel GUI  -->  {url}\n  Press Ctrl+C to stop.\n")
    app.run(host="127.0.0.1", port=port, debug=False, threaded=True)
