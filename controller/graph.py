"""Findings -> privilege attack graph -> ranked paths and choke points.

Nodes are attacker privileges, not hosts:
  exec:<host>            the attacker can run code on <host>
  access:<host>:<port>   the attacker holds a working login to that service
  goal                   the attacker can read the bank data

An edge exists only when (a) the source privilege can *really* reach the target
service (measured, see scan.reachability) and (b) a finding on that service gives
a way in. Edge probability comes from EPSS for CVEs, or from a stated analyst
prior for weaknesses that have no CVE (a weak login, a password left in a file).
Priors are labelled as such in the output so nobody mistakes them for measurements.
"""
from __future__ import annotations

import heapq
import math
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .docker import LabHost
from .inventory import Component, Credential
from .scan import Service
from .vulns import Cve

GOAL_SERVICES = {"core-db", "core-db-standby"}

# Analyst-set priors, NOT measurements: chance an attacker succeeds at the step.
PRIORS = {
    "insecure_app": 0.90,       # known-vulnerable application exposed
    "ssh_password": 0.30,       # password login enabled; strength unknown to a scanner
    "stored_credential": 0.90,  # plaintext credential in a file; validity not tested
}
KNOWN_INSECURE_APPS = {
    "OWASP Juice Shop": "Deliberately vulnerable web application (OWASP training target)",
}
# The same apps as identified by the credentialed inventory (nmap does not always
# recognise the port as HTTP, so the page-title check alone can miss them).
KNOWN_INSECURE_COMPONENTS = {"juice_shop": "OWASP Juice Shop"}
ATTACK = {
    "T1190": "Exploit Public-Facing Application",
    "T1210": "Exploitation of Remote Services",
    "T1110.001": "Brute Force: Password Guessing",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "local": "Local access on a host already controlled",
}


@dataclass
class Finding:
    id: str
    host: str
    port: int
    kind: str  # insecure_app | ssh_password | cve | stored_credential
    title: str
    technique: str
    p: float
    p_source: str
    evidence: dict = field(default_factory=dict)


@dataclass
class Edge:
    src: str
    dst: str
    p: float
    technique: str
    finding: Optional[str]
    p_source: str


def build_findings(hosts: List[LabHost], services: List[Service],
                   comps: Dict[str, List[Component]], creds: List[Credential],
                   cves: Dict[str, List[Cve]]) -> List[Finding]:
    by_ip = {h.ip: h for h in hosts}
    out: List[Finding] = []

    def add(**kw):
        out.append(Finding(id=f"F{len(out) + 1:02d}", **kw))

    for s in services:
        h = by_ip.get(s.ip)
        if not h:
            continue
        title = s.scripts.get("http-title", "")
        for app, why in KNOWN_INSECURE_APPS.items():
            if app in title:
                add(host=h.name, port=s.port, kind="insecure_app", title=f"{app}: {why}",
                    technique="T1190", p=PRIORS["insecure_app"], p_source="analyst prior",
                    evidence={"http_title": title})
        auth = s.scripts.get("ssh-auth-methods", "")
        if "password" in auth:
            add(host=h.name, port=s.port, kind="ssh_password",
                title="SSH accepts password logins", technique="T1110.001",
                p=PRIORS["ssh_password"], p_source="analyst prior",
                evidence={"auth_methods": " ".join(auth.split())})

    for host, items in comps.items():
        h = next(x for x in hosts if x.name == host)
        for c in items:
            app = KNOWN_INSECURE_COMPONENTS.get(c.name)
            already = any(f.kind == "insecure_app" and f.host == host and f.port == c.port for f in out)
            if app and not already:
                add(host=host, port=c.port, kind="insecure_app",
                    title=f"{app} {c.version}: {KNOWN_INSECURE_APPS[app]}",
                    technique="T1190", p=PRIORS["insecure_app"], p_source="analyst prior",
                    evidence={"component": c.name, "version": c.version, "source": "credentialed inventory"})
            all_cves = cves.get(c.cpe, [])
            relevant = [v for v in all_cves if v.network and v.code_exec_like]
            if all_cves and not relevant:
                add(host=host, port=c.port, kind="cve_info",
                    title=f"{c.name} {c.version}: {len(all_cves)} CVE(s), none remote takeover-class",
                    technique="-", p=0.0, p_source="informational",
                    evidence={"cpe": c.cpe, "cves_matched": len(all_cves),
                              "top": [{"id": v.id, "cvss": v.score, "epss": v.epss} for v in all_cves[:3]]})
            if not relevant:
                continue
            ranked = sorted(relevant, key=lambda v: (v.epss or 0.0, v.score), reverse=True)
            best = ranked[0]
            add(host=host, port=c.port, kind="cve",
                title=f"{c.name} {c.version}: {len(relevant)} network CVE(s) with high C/I impact",
                technique="T1190" if h.zone == "dmz" else "T1210",
                p=best.epss if best.epss is not None else 0.0,
                p_source="EPSS (max over matching CVEs)",
                evidence={"cpe": c.cpe, "cves_matched": len(all_cves), "cves_relevant": len(relevant),
                          "top": [{"id": v.id, "cvss": v.score, "epss": v.epss} for v in ranked[:3]]})

    for cr in creds:
        target = by_ip.get(cr.grants_ip)
        add(host=cr.host, port=cr.grants_port, kind="stored_credential",
            title=f"{cr.kind} credential for '{cr.user}' at {cr.path}"
                  + (f" opens {target.name}:{cr.grants_port}" if target else ""),
            technique="T1552.001", p=PRIORS["stored_credential"], p_source="analyst prior",
            evidence={"file": cr.path, "user": cr.user,
                      "grants": f"{target.name if target else cr.grants_ip}:{cr.grants_port}"})
    return out


class AttackGraph:
    def __init__(self, hosts: List[LabHost], reach: List[Tuple[str, str, int]],
                 findings: List[Finding]) -> None:
        self.hosts = {h.name: h for h in hosts}
        self.reach = set(reach)
        self.findings = findings
        self.start = {f"exec:{h.name}" for h in hosts if h.zone == "attacker"}
        self.edges: List[Edge] = []
        self._build()

    def _build(self) -> None:
        by_ip = {h.ip: h.name for h in self.hosts.values()}
        entry = {"insecure_app", "ssh_password", "cve"}
        for src, dst, port in self.reach:
            for f in self.findings:
                if f.kind in entry and f.host == dst and f.port == port and f.p > 0:
                    self.edges.append(Edge(f"exec:{src}", f"exec:{dst}", f.p, f.technique, f.id, f.p_source))
        for f in self.findings:
            if f.kind != "stored_credential":
                continue
            target, port = f.evidence["grants"].rsplit(":", 1)
            target = by_ip.get(target, target)
            access = f"access:{target}:{port}"
            if (f.host, target, int(port)) in self.reach:
                self.edges.append(Edge(f"exec:{f.host}", access, f.p, f.technique, f.id, f.p_source))
            self.edges.append(Edge(f"exec:{target}", access, 1.0, "local", None, "certain"))
        for name, h in self.hosts.items():
            if h.service in GOAL_SERVICES:
                self.edges.append(Edge(f"exec:{name}", "goal", 1.0, "local", None, "certain"))
                for e in list(self.edges):
                    if e.dst.startswith(f"access:{name}:"):
                        self.edges.append(Edge(e.dst, "goal", 1.0, "local", None, "certain"))
        # keep the most likely edge per (src, dst); alternatives stay in the findings list
        best: Dict[Tuple[str, str], Edge] = {}
        for e in self.edges:
            k = (e.src, e.dst)
            if k not in best or e.p > best[k].p:
                best[k] = e
        self.edges = list(best.values())

    # ------------------------------------------------------------------ analysis
    def _adj(self, banned: Set[str] = frozenset()) -> Dict[str, List[Edge]]:
        adj: Dict[str, List[Edge]] = {}
        for e in self.edges:
            if _host_of(e.src) in banned or _host_of(e.dst) in banned:
                continue
            adj.setdefault(e.src, []).append(e)
        return adj

    def paths(self, limit: int = 10) -> List[dict]:
        """Every simple path to the goal, most probable first."""
        adj, found = self._adj(), []

        def dfs(node: str, seen: List[str], used: List[Edge]) -> None:
            if node == "goal":
                found.append(list(used))
                return
            for e in adj.get(node, []):
                if e.dst not in seen:
                    dfs(e.dst, seen + [e.dst], used + [e])

        for s in self.start:
            dfs(s, [s], [])
        ranked = sorted(found, key=lambda es: math.prod(e.p for e in es), reverse=True)
        return [{"probability": round(math.prod(e.p for e in es), 4),
                 "nodes": [es[0].src] + [e.dst for e in es],
                 "steps": [asdict(e) for e in es]} for es in ranked[:limit]]

    def reachable(self, banned: Set[str] = frozenset()) -> bool:
        adj = self._adj(banned)
        stack, seen = list(self.start), set(self.start)
        while stack:
            for e in adj.get(stack.pop(), []):
                if e.dst == "goal":
                    return True
                if e.dst not in seen:
                    seen.add(e.dst)
                    stack.append(e.dst)
        return False

    def chokepoints(self) -> List[str]:
        """Hosts whose quarantine alone cuts every path to the goal."""
        starts = {_host_of(s) for s in self.start}
        goals = {n for n, h in self.hosts.items() if h.service in GOAL_SERVICES}
        if not self.reachable():
            return []
        return [n for n in self.hosts if n not in starts | goals and not self.reachable({n})]

    def most_probable(self) -> Optional[dict]:
        """Dijkstra on -log p, as in the simulator, for a fast single answer."""
        adj, dist, prev = self._adj(), {}, {}
        heap = [(0.0, s) for s in self.start]
        for s in self.start:
            dist[s] = 0.0
        while heap:
            d, u = heapq.heappop(heap)
            if u == "goal":
                break
            if d > dist.get(u, math.inf):
                continue
            for e in adj.get(u, []):
                nd = d - math.log(e.p)
                if nd < dist.get(e.dst, math.inf):
                    dist[e.dst], prev[e.dst] = nd, e
                    heapq.heappush(heap, (nd, e.dst))
        if "goal" not in dist:
            return None
        steps, node = [], "goal"
        while node in prev:
            steps.append(prev[node])
            node = prev[node].src
        steps.reverse()
        return {"probability": round(math.exp(-dist["goal"]), 4), "steps": [asdict(e) for e in steps]}

    def to_dict(self) -> dict:
        nodes = sorted({e.src for e in self.edges} | {e.dst for e in self.edges})
        return {"start": sorted(self.start), "nodes": nodes, "edges": [asdict(e) for e in self.edges]}


def _host_of(node: str) -> str:
    parts = node.split(":")
    return parts[1] if len(parts) > 1 else node
