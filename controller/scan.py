"""Network scan and measured reachability.

The scan runs from the router's namespace (a leg in every zone) to find every
open service. Reachability is then *measured* from inside each host, so the
graph reflects what the firewall really allows, not what the ruleset claims.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from . import docker


@dataclass
class Service:
    ip: str
    port: int
    name: str
    product: str = ""
    version: str = ""
    scripts: Dict[str, str] = field(default_factory=dict)


def nmap(ips: List[str], full: bool = True) -> List[Service]:
    ports = ["-p-"] if full else ["--top-ports", "1000"]
    xml = docker.run_in_netns(
        docker.ROUTER,
        ["-n", "-Pn", "-T4", *ports, "-sV", "--script", "ssh-auth-methods,http-title", "-oX", "-", *ips],
        image=docker.SCANNER_IMAGE, timeout=1200,
    )
    services: List[Service] = []
    root = ET.fromstring(xml)
    for host in root.iter("host"):
        addr = host.find("address[@addrtype='ipv4']")
        if addr is None:
            continue
        for p in host.iter("port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            scripts = {s.get("id"): s.get("output", "") for s in p.iter("script")}
            services.append(Service(
                ip=addr.get("addr"), port=int(p.get("portid")),
                name=svc.get("name", "") if svc is not None else "",
                product=svc.get("product", "") if svc is not None else "",
                version=svc.get("version", "") if svc is not None else "",
                scripts=scripts,
            ))
    return services


def reachability(hosts: List[docker.LabHost], services: List[Service]) -> List[Tuple[str, str, int]]:
    """(source host, destination host, port) for every service a host can really open."""
    by_ip = {h.ip: h.name for h in hosts}

    def probe_from(src: docker.LabHost) -> List[Tuple[str, str, int]]:
        targets = [f"{s.ip}:{s.port}" for s in services if s.ip != src.ip]
        if not targets:
            return []
        script = ("for t in " + " ".join(targets) + "; do "
                  "nc -z -w 1 ${t%:*} ${t#*:} >/dev/null 2>&1 && echo $t; done")
        out = docker.run_in_netns(src.name, ["sh", "-c", script], timeout=300)
        edges = []
        for line in out.split():
            ip, port = line.rsplit(":", 1)
            edges.append((src.name, by_ip.get(ip, ip), int(port)))
        return edges

    with ThreadPoolExecutor(max_workers=6) as pool:
        return [e for batch in pool.map(probe_from, hosts) for e in batch]
