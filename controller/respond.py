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


def reset_lab() -> dict:
    """Restore the lab to a clean pre-incident state (for repeat episodes)."""
    for h in docker.lab_hosts():
        if is_quarantined(h.name):
            release(h.name)
    subprocess.run([docker.DOCKER, "compose", "-f", COMPOSE, "down", "-v"],
                   capture_output=True, text=True, timeout=180)
    r = subprocess.run([docker.DOCKER, "compose", "-f", COMPOSE, "up", "-d", "--wait"],
                       capture_output=True, text=True, timeout=300)
    subprocess.run(["sh", NETINIT], capture_output=True, text=True, timeout=120)
    return {"action": "reset", "ok": r.returncode == 0}
