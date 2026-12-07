# Redesign: from simulator to a live self-healing lab

The original project simulated an attacker, traffic and a detector inside one Python
process, so every number it reported came from data it generated itself. The redesign
runs **real services, real attacks, real sensors and real containment** in an isolated
container lab on one Mac, and keeps the simulator as a "what-if" mode.

## Pipeline

```
Caldera campaigns ──► lab network ──► sensors (Zeek, Suricata, Falco)
                                          │
                                          ▼
              scanner (nmap + NVD/EPSS + ATT&CK) ──► attack graph
                                          │
                                          ▼
                     controller: features → ML detector → risk on graph
                                          │
                                          ▼
          response playbooks (human-approved): quarantine via nftables,
          kill + redeploy container, fail over database, fail back
                                          │
                                          ▼
                       dashboard (existing frontend, live data)
```

## Lab topology

| Zone | Subnet | Hosts | Reachable from |
|---|---|---|---|
| attacker | 10.66.10.0/24 | Caldera, attacker box | — |
| dmz | 10.66.20.0/24 | web app, API | attacker (any port) |
| internal | 10.66.30.0/24 | workstation, file server | dmz on tcp 22, 8080 |
| secure | 10.66.40.0/24 | Postgres primary + replica | internal on tcp 5432 |

Every zone is its own Docker bridge with masquerading off, so no lab host can reach
the internet. Hosts route through one **router container** (`.254` in every zone)
whose nftables ruleset is the zone policy. Containment is a member of the
`quarantine` set in that ruleset: adding an address cuts even established sessions.

Hosts are never given `NET_ADMIN`. Their default route is set from outside by
`lab/scripts/netinit.sh`, which a compromised host therefore cannot undo.

## Phases

| # | Deliverable | Done when |
|---|---|---|
| 0 | Runtime (OrbStack), routed zone fabric, policy, quarantine primitive | `lab/scripts/verify.sh` passes |
| 1 | Real vulnerable services + database replica | services healthy, exploitable path exists end to end |
| 2 | Scanner → real attack graph (CVE, EPSS, ATT&CK) | graph built from a live scan, paths to the DB ranked |
| 3 | Caldera multi-stage campaigns, repeatable | campaign reaches the DB with healing off |
| 4 | Sensors + feature pipeline + ML detector (labels from Caldera's operation log) | per-step detection metrics, cross-checked on a public dataset |
| 5 | Response playbooks with human approval | quarantine, redeploy and failover work live |
| 6 | Evaluation: N campaigns healing on vs off | MTTD, MTTR, availability with confidence intervals |
| 7 | Dashboard on live data + demo | end-to-end demo recorded |

## Run the lab

```bash
docker compose -f lab/compose.yaml up -d --build --wait
lab/scripts/netinit.sh      # also after any container restart: a restart resets its route
lab/scripts/verify.sh       # acceptance test
docker compose -f lab/compose.yaml down        # stop (add -v to wipe the databases)
```

### Attack graph (Phase 2)

```bash
uv venv --python 3.13 --managed-python .venv   # once: Homebrew Pythons here ship a broken XML module
.venv/bin/python -m controller graph           # ~2.5 min; writes lab/out/attack_graph.json
.venv/bin/python -m unittest discover -s tests # offline tests
```

Pipeline: credentialed inventory (exact versions via `docker exec`, credential-file audit
with secrets redacted) → full-port nmap from the router → reachability **measured** from
inside every host → NVD CVEs filtered to our exact product and version → FIRST EPSS →
privilege graph → ranked paths and choke points.

First live result (2026-12-08): attacker → Juice Shop (T1190) → file server via an
OpenSSH 10.0p2 CVE that hits musl-based sshd without PAM (CVE-2026-123158, EPSS 0.896)
→ stored `bankapp` credential (T1552.001) → bank DB. Path probability 0.726. Choke
points: `lab-web`, `lab-files`.

Caveats, stated rather than hidden:
* Probabilities for weaknesses without a CVE (exposed insecure app, password SSH,
  credential in a file) are **analyst priors**, labelled as such in the output.
* EPSS is the probability of exploitation in the wild within 30 days, used here as a
  likelihood weight, not as a per-attempt success rate.
* "Takeover-class" means network vector with high confidentiality and integrity impact.
  It is a proxy: it also admits some client-side bugs (ssh, scp).
* NVD's own CPE matching both over-matches (platform-only entries) and under-matches
  (versions with an update such as `p1`); `controller/vulns.py` re-filters every CVE
  and is covered by tests on known boundaries (CVE-2024-6387, CVE-2022-3602).

Status: Phases 0, 1 and 2 done. Services: Juice Shop (`10.66.20.10:3000`), file server
(`10.66.30.10`, ssh 22 + share 8080), Postgres primary (`10.66.40.10`) streaming to a
hot standby (`10.66.40.11`), 500 synthetic bank accounts. The whole lab idles at ~200 MB RAM.

## What survives from the simulator

* `frontend/`: 2D topology and panels, rewired to live data.
* `backend/attack_graph.py`: graph logic, fed by the scanner instead of a fixed topology.
* `backend/services.py`: failover logic, becomes the real orchestrator.
* `backend/simulator.py`: kept as the what-if mode.

## Safety

The lab only ever targets its own containers. Vulnerable services sit on bridges with no
masquerading and no published ports; only the controller and dashboard publish to
`localhost`.

## Resource budget (M4, 16 GB)

OrbStack VM ~1 GB, router + hosts ~1 GB, Caldera ~0.5 GB, Zeek + Suricata ~0.7 GB,
Falco ~0.2 GB, Postgres x2 ~0.5 GB, controller + ML ~1.5 GB: about 6 GB in total.
