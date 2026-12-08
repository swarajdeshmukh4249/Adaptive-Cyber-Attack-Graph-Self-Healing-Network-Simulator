"""Read-only HTTP API over the live lab, so any frontend can consume it as JSON.

Deliberately separate from backend/server.py (which serves the simulator): this
process touches none of those files. It exposes the artifacts the controller
writes to lab/out/, plus live host/quarantine status queried from Docker.

Run:  python -m controller serve [--port 8099]
CORS is open (GET only) so a frontend served from any dev origin can call it.

Endpoints (all GET, all JSON):
  /api/lab/status       composite: containers up, which are quarantined, DB primary
  /api/lab/hosts        live hosts with zone, ip, service, quarantined flag
  /api/lab/graph        lab/out/attack_graph.json (hosts, findings, paths, chokepoints)
  /api/lab/detector     lab/out/detector_report.json (metrics, feature importance)
  /api/lab/incident     lab/out/incident_latest.json (most recent healing episode)
  /api/lab/incidents    summaries of every lab/out/incident_*.json
  /api/lab/evaluation   lab/out/evaluation.json (healing on vs off, with CIs)
"""
from __future__ import annotations

import argparse
import glob
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import docker, respond

OUT = Path(__file__).resolve().parent.parent / "lab" / "out"
WEBUI = Path(__file__).resolve().parent.parent / "webui"
_CTYPES = {".html": "text/html", ".js": "text/javascript", ".css": "text/css",
           ".svg": "image/svg+xml", ".json": "application/json", ".ico": "image/x-icon"}


def _file(name: str):
    p = OUT / name
    if not p.exists():
        return {"available": False, "reason": f"{name} not generated yet"}
    return json.loads(p.read_text())


def _hosts() -> list:
    out = []
    for h in docker.lab_hosts():
        out.append({"name": h.name, "ip": h.ip, "zone": h.zone, "service": h.service,
                    "quarantined": respond.is_quarantined(h.name)})
    return out


def _status() -> dict:
    hosts = _hosts()
    # which DB node is currently the primary (failover changes this)
    primary = None
    for node in ("lab-db", "lab-db-replica"):
        r = docker.exec_in(node, ["psql", "-U", "postgres", "-tAc", "select pg_is_in_recovery()"])
        if r is not None and r.strip() == "f":
            primary = node
            break
    return {"containers_up": len(hosts), "quarantined": [h["name"] for h in hosts if h["quarantined"]],
            "db_primary": primary, "hosts": hosts}


def _incidents() -> list:
    rows = []
    for p in sorted(glob.glob(str(OUT / "incident_*.json"))):
        d = json.loads(Path(p).read_text())
        rows.append({"file": Path(p).name, "generated_at": d.get("generated_at"),
                     "heal": d.get("heal"), "detected": d.get("detected"),
                     "contained": d.get("contained"), "mttd_s": d.get("mttd_s"),
                     "mttr_s": d.get("mttr_s")})
    return rows


ROUTES = {
    "/api/lab/status": _status,
    "/api/lab/hosts": _hosts,
    "/api/lab/graph": lambda: _file("attack_graph.json"),
    "/api/lab/detector": lambda: _file("detector_report.json"),
    "/api/lab/incident": lambda: _file("incident_latest.json"),
    "/api/lab/incidents": _incidents,
    "/api/lab/evaluation": lambda: _file("evaluation.json"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # quiet
        pass

    def _send(self, payload, status=200):
        body = json.dumps(payload, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_static(self, rel: str):
        # serve the starter frontend from webui/ (same origin as the API, so no CORS)
        target = (WEBUI / rel).resolve()
        if WEBUI not in target.parents and target != WEBUI or not target.is_file():
            return self._send({"error": "not found", "endpoints": sorted(ROUTES)}, 404)
        body = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", _CTYPES.get(target.suffix, "application/octet-stream"))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/lab":
            return self._send({"endpoints": sorted(ROUTES)})
        if path.startswith("/api/"):
            fn = ROUTES.get(path)
            if not fn:
                return self._send({"error": "not found", "endpoints": sorted(ROUTES)}, 404)
            try:
                return self._send(fn())
            except Exception as exc:  # never crash the server on one bad read
                return self._send({"error": str(exc)}, 500)
        # everything else: the starter dashboard
        return self._send_static("index.html" if path == "/" else path.lstrip("/"))


def serve(port: int = 8099) -> int:
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"live-lab API on http://127.0.0.1:{port}/api/lab  (Ctrl-C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="controller serve")
    ap.add_argument("--port", type=int, default=8099)
    args = ap.parse_args(argv)
    return serve(args.port)
