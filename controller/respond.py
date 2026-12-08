"""Real self-healing actions against the live lab.

Every action here changes the actual running lab, not a model of it:
  quarantine   add a host's IP to the router's nftables quarantine set (cuts it
               off in both directions, including established sessions)
  redeploy     recreate a host's container from its image (a clean rebuild) and
               re-apply its route
  failover_db  promote the hot standby so the database service survives even when
               the primary's host must be taken away
  verify       prove, by re-attacking, that the path to the crown jewel is cut

Actions are gated by approve(): a human confirms, or an operator policy
auto-approves after a stated SOC delay. The delay is recorded, so the cost of the
approval step is visible in the incident timeline.
"""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List

from . import docker

REPO = Path(__file__).resolve().parent.parent
COMPOSE = str(REPO / "lab" / "compose.yaml")
NETINIT = str(REPO / "lab" / "scripts" / "netinit.sh")
QSET = ("inet", "lab", "quarantine")


def _ip(host: str) -> str:
    return next(h.ip for h in docker.lab_hosts() if h.name == host)


def _service(host: str) -> str:
    return host[len("lab-"):] if host.startswith("lab-") else host


def quarantine(host: str) -> dict:
    ip = _ip(host)
    docker.run(["exec", "lab-router", "nft", "add", "element", *QSET, "{ %s }" % ip], check=False)
    return {"action": "quarantine", "host": host, "ip": ip, "ok": is_quarantined(host)}


def release(host: str) -> dict:
    ip = _ip(host)
    docker.run(["exec", "lab-router", "nft", "delete", "element", *QSET, "{ %s }" % ip], check=False)
    return {"action": "release", "host": host, "ip": ip, "ok": not is_quarantined(host)}


def is_quarantined(host: str) -> bool:
    ip = _ip(host)
    out = docker.run(["exec", "lab-router", "nft", "list", "set", *QSET]).stdout
    return ip in out


def redeploy(host: str) -> dict:
    svc = _service(host)
    r = subprocess.run([docker.DOCKER, "compose", "-f", COMPOSE, "up", "-d",
                        "--force-recreate", "--no-deps", svc],
                       capture_output=True, text=True, timeout=180)
    subprocess.run(["sh", NETINIT, host], capture_output=True, text=True, timeout=60)
    return {"action": "redeploy", "host": host, "service": svc, "ok": r.returncode == 0}


def failover_db() -> dict:
    """Promote the standby. The service is then served by the replica."""
    before = docker.exec_in("lab-db-replica", ["psql", "-U", "postgres", "-tAc",
                                               "select pg_is_in_recovery()"]) or ""
    docker.exec_in("lab-db-replica", ["psql", "-U", "postgres", "-tAc", "select pg_promote()"])
    time.sleep(2)
    after = docker.exec_in("lab-db-replica", ["psql", "-U", "postgres", "-tAc",
                                              "select pg_is_in_recovery()"]) or ""
    rows = docker.exec_in("lab-db-replica", ["psql", "-U", "postgres", "-d", "bank", "-tAc",
                                             "select count(*) from bank.accounts"]) or ""
    return {"action": "failover_db", "was_standby": before.strip() == "t",
            "now_primary": after.strip() == "f", "rows_on_standby": rows.strip(),
            "ok": after.strip() == "f" and rows.strip() == "500"}


def verify_contained() -> dict:
    """Re-run the attack; containment holds if it cannot reach the database."""
    from . import campaign
    c = campaign.Campaign(label="verify")
    c.recon()
    foothold = c.exploit_web()
    reached_db = False
    if foothold and c.pivot_ssh():
        c.loot_credential()
        reached_db = c.exfil_db()
    return {"action": "verify", "web_foothold": foothold, "reached_db": reached_db,
            "ok": not reached_db}


def approve(action: str, auto: bool, soc_delay: float) -> dict:
    """Human-in-the-loop gate. Returns the decision and how long it took."""
    t0 = time.time()
    if auto:
        time.sleep(soc_delay)
        return {"approved": True, "mode": "auto", "wait_s": round(time.time() - t0, 2)}
    if not sys.stdin.isatty():
        return {"approved": False, "mode": "no-tty", "wait_s": 0.0}
    ans = input(f"\nAPPROVE response '{action}'? [y/N] ").strip().lower()
    return {"approved": ans == "y", "mode": "human", "wait_s": round(time.time() - t0, 2)}


def wait_web_ready(timeout: float = 120.0) -> bool:
    """Block until Juice Shop is genuinely exploitable, not merely answering HTTP.

    The compose healthcheck only checks that the port responds; the login endpoint
    (and its DB) can still be warming up. We poll the actual auth-bypass until it
    returns a token, so an episode never runs against a half-ready app.
    """
    import base64
    import json as _json
    web = next((h.ip for h in docker.lab_hosts() if h.name == "lab-web"), None)
    if not web:
        return False
    payload = _json.dumps({"email": "' OR true--", "password": "x"})
    b64 = base64.b64encode(payload.encode()).decode()
    script = (f"echo {b64} | base64 -d | curl -s -m 5 -H 'Content-Type: application/json' "
              f"-d @- http://{web}:3000/rest/user/login | grep -q authentication && echo READY")
    deadline = time.time() + timeout
    streak = 0
    while time.time() < deadline:
        out = docker.run_in_netns("lab-attacker", ["sh", "-c", script],
                                  image="cyberlab/redteam", timeout=15)
        streak = streak + 1 if "READY" in out else 0
        if streak >= 2:  # two consecutive successes: readiness is stable, not marginal
            return True
        time.sleep(2)
    return False


def reset_lab() -> dict:
    """Restore the lab to a clean pre-incident state (for repeat episodes).

    Only the parts an episode actually changes are rebuilt: web and files (which
    healing quarantines and redeploys) and the replica (which failover promotes,
    so its volume is wiped to force a fresh clone from the primary). The database
    primary, router and attacker stay warm — a full `down -v` was recreating
    everything at once and made Juice Shop take minutes to become exploitable;
    this way it is ready in seconds.
    """
    def dc(*args, timeout=180):
        return subprocess.run([docker.DOCKER, "compose", "-f", COMPOSE, *args],
                              capture_output=True, text=True, timeout=timeout)

    for h in docker.lab_hosts():
        if is_quarantined(h.name):
            release(h.name)
    dc("rm", "-sf", "web", "files", "db-replica")
    subprocess.run([docker.DOCKER, "volume", "rm", "cyberlab_db-replica"],
                   capture_output=True, text=True, timeout=30)
    r = dc("up", "-d", "--no-deps", "--wait", "web", "files", "db-replica", timeout=300)
    subprocess.run(["sh", NETINIT, "lab-web", "lab-files", "lab-db-replica"],
                   capture_output=True, text=True, timeout=60)
    ready = wait_web_ready()
    return {"action": "reset", "ok": r.returncode == 0 and ready, "web_ready": ready}
