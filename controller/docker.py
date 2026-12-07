"""Thin wrappers over the Docker CLI."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Dict, List, Optional

PROJECT = "cyberlab"
HELPER_IMAGE = "cyberlab/host"
SCANNER_IMAGE = "cyberlab/scanner"
ROUTER = "lab-router"


def _docker_bin() -> str:
    found = shutil.which("docker")
    if found:
        return found
    orb = os.path.expanduser("~/.orbstack/bin/docker")
    if os.path.exists(orb):
        return orb
    raise RuntimeError("docker CLI not found: is OrbStack installed and running?")


DOCKER = _docker_bin()


def run(args: List[str], timeout: float = 120, check: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run([DOCKER, *args], capture_output=True, text=True, timeout=timeout, check=check)


def exec_in(container: str, cmd: List[str], timeout: float = 30, user: Optional[str] = None) -> Optional[str]:
    """Run a command inside a container; None if it fails (e.g. the binary is absent)."""
    args = ["exec"] + (["-u", user] if user else []) + [container, *cmd]
    try:
        res = run(args, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None
    return (res.stdout + res.stderr) if res.returncode == 0 else None


def run_in_netns(container: str, cmd: List[str], image: str = HELPER_IMAGE, timeout: float = 600) -> str:
    """Run a throwaway container inside another container's network namespace."""
    res = run(["run", "--rm", "--network", f"container:{container}", image, *cmd], timeout=timeout)
    return res.stdout


def sh_in_netns(container: str, script: str, image: str = HELPER_IMAGE,
                timeout: float = 120) -> subprocess.CompletedProcess:
    """Run a shell script in a host's network namespace; keep the exit code and output.

    Used by the campaign runner so each step originates from the right zone and
    its success/failure is recorded honestly.
    """
    return run(["run", "--rm", "--network", f"container:{container}", image, script], timeout=timeout)


@dataclass
class LabHost:
    name: str
    ip: str
    zone: str
    gateway: str
    service: str = ""
    labels: Dict[str, str] = field(default_factory=dict)


def lab_hosts() -> List[LabHost]:
    """Every running lab host (the router carries no lab.zone label and is excluded)."""
    ids = run(["ps", "-q", "--filter", f"label=com.docker.compose.project={PROJECT}",
               "--filter", "label=lab.zone"], check=True).stdout.split()
    if not ids:
        return []
    info = json.loads(run(["inspect", *ids], check=True).stdout)
    hosts = []
    for c in info:
        labels = c["Config"]["Labels"] or {}
        nets = c["NetworkSettings"]["Networks"]
        ip = next(iter(nets.values()))["IPAddress"] if nets else ""
        hosts.append(LabHost(
            name=c["Name"].lstrip("/"), ip=ip, zone=labels.get("lab.zone", ""),
            gateway=labels.get("lab.gateway", ""), service=labels.get("lab.service", ""),
            labels=labels,
        ))
    return sorted(hosts, key=lambda h: tuple(int(p) for p in h.ip.split(".")) if h.ip else (999,))
