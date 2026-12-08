"""python3 -m controller graph [--fast]

Scans the running lab, pulls real vulnerability data and writes the attack graph
to lab/out/attack_graph.json, then prints a readable report.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from . import campaign, docker, inventory, scan, vulns
from .graph import ATTACK, AttackGraph, build_findings

OUT = Path(__file__).resolve().parent.parent / "lab" / "out"


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)


def cmd_graph(args) -> int:
    hosts = docker.lab_hosts()
    if not hosts:
        log("no lab hosts running: docker compose -f lab/compose.yaml up -d --wait")
        return 1
    log(f"inventory: {len(hosts)} hosts")
    comps = inventory.components(hosts)
    creds = inventory.credentials(hosts)

    log("nmap: scanning every port on every host from the router (about 2 min)"
        if not args.fast else "nmap: top 1000 ports")
    services = scan.nmap([h.ip for h in hosts], full=not args.fast)
    log(f"nmap: {len(services)} open services")

    log("reachability: probing every service from inside every host")
    reach = scan.reachability(hosts, services)

    cve_map = {}
    for c in {c.cpe for items in comps.values() for c in items}:
        try:
            cve_map[c] = vulns.cves_for(c)
            log(f"nvd: {c} -> {len(cve_map[c])} CVEs")
        except Exception as exc:  # offline with no cache
            log(f"nvd: {c} unavailable ({exc})")
            cve_map[c] = []
    all_cves = [v for vs in cve_map.values() for v in vs if v.network and v.code_exec_like]
    if all_cves:
        try:
            vulns.add_epss(all_cves)
        except Exception as exc:
            log(f"epss unavailable ({exc})")

    findings = build_findings(hosts, services, comps, creds, cve_map)
    g = AttackGraph(hosts, reach, findings)
    paths = g.paths()
    result = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "hosts": [{**asdict(h), "components": [asdict(c) for c in comps.get(h.name, [])],
                   "services": [asdict(s) for s in services if s.ip == h.ip]} for h in hosts],
        "reachability": [{"src": s, "dst": d, "port": p} for s, d, p in sorted(reach)],
        "findings": [asdict(f) for f in findings],
        "graph": g.to_dict(),
        "paths": paths,
        "most_probable": g.most_probable(),
        "chokepoints": g.chokepoints(),
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "attack_graph.json").write_text(json.dumps(result, indent=2))
    report(result)
    log(f"wrote {OUT / 'attack_graph.json'}")
    return 0


def report(r: dict) -> None:
    print("\nHOSTS")
    for h in r["hosts"]:
        svc = ", ".join(f"{s['port']}/{s['product'] or s['name']}" for s in h["services"]) or "-"
        comp = ", ".join(f"{c['name']} {c['version']}" for c in h["components"]) or "-"
        print(f"  {h['name']:<15} {h['zone']:<9} {h['ip']:<12} services: {svc}\n"
              f"  {'':<15} {'':<9} {'':<12} components: {comp}")

    print("\nREACHABILITY (measured)")
    for e in r["reachability"]:
        print(f"  {e['src']:<15} -> {e['dst']}:{e['port']}")

    print("\nFINDINGS")
    for f in r["findings"]:
        print(f"  {f['id']} {f['host']}:{f['port']:<5} {f['technique']:<10} p={f['p']:.3f} ({f['p_source']})\n"
              f"      {f['title']}")
        for v in f["evidence"].get("top", []):
            print(f"      {v['id']}  CVSS {v['cvss']}  EPSS {v['epss']}")

    print("\nATTACK PATHS TO THE BANK DATA (most probable first)")
    if not r["paths"]:
        print("  none: the goal is unreachable")
    for i, p in enumerate(r["paths"], 1):
        print(f"  #{i}  p={p['probability']:.4f}")
        for s in p["steps"]:
            name = ATTACK.get(s["technique"], s["technique"])
            print(f"      {s['src']:<24} -> {s['dst']:<24} {s['technique']:<10} {name} (p={s['p']:.2f}, {s['p_source']})")
    print("\nCHOKE POINTS (quarantining one of these alone cuts every path)")
    print("  " + (", ".join(r["chokepoints"]) or "none"))


def main() -> int:
    ap = argparse.ArgumentParser(prog="controller")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("graph", help="scan the lab and build the attack graph")
    g.add_argument("--fast", action="store_true", help="top 1000 ports instead of all")
    c = sub.add_parser("campaign", help="run a labelled attack or benign campaign against the lab")
    c.add_argument("mode", choices=["attack", "benign"])
    sub.add_parser("detect", help="label captured flows and train/evaluate the detector")
    d = sub.add_parser("defend", help="run one closed-loop self-healing episode")
    d.add_argument("--no-heal", action="store_true", help="baseline: detect but take no action")
    d.add_argument("--ask", action="store_true", help="require interactive human approval")
    d.add_argument("--soc-delay", type=float, default=3.0, help="auto-approval delay (s)")
    e = sub.add_parser("evaluate", help="repeat healing-on vs healing-off episodes for stats")
    e.add_argument("--trials", type=int, default=5, help="episodes per mode")
    e.add_argument("--soc-delay", type=float, default=3.0)
    sub.add_parser("reset", help="restore the lab to a clean pre-incident state")
    sv = sub.add_parser("serve", help="read-only HTTP API over the live lab (for a frontend)")
    sv.add_argument("--port", type=int, default=8099)
    args = ap.parse_args()
    if args.cmd == "serve":
        from . import api
        return api.serve(args.port)
    if args.cmd == "campaign":
        res = campaign.run(args.mode)
        return 0 if res.get("ok") else 0
    if args.cmd == "detect":
        from . import detect
        return detect.train_and_report()
    if args.cmd == "defend":
        from . import heal
        inc = heal.run_episode(heal=not args.no_heal, auto_approve=not args.ask,
                               soc_delay=args.soc_delay)
        return 0 if inc.get("contained") or args.no_heal else 2
    if args.cmd == "evaluate":
        from . import evaluate
        return evaluate.run(args.trials, args.soc_delay)
    if args.cmd == "reset":
        from . import respond
        print(respond.reset_lab())
        return 0
    return {"graph": cmd_graph}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
