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

### Campaigns (Phase 3)

```bash
docker build -t cyberlab/redteam lab/images/redteam
.venv/bin/python -m controller campaign attack   # the graph's path, entry -> DB
.venv/bin/python -m controller campaign benign   # look-alike normal activity
```

A scripted runner (chosen over MITRE Caldera: Caldera is a heavy from-source build
whose agents need a heavier target image than our Alpine hosts). Each step runs from
inside the network namespace of the host that would really perform it, so traffic
crosses the zone router exactly as a genuine action would. Steps, all verified live:

| # | Technique | From → to | Real action |
|---|---|---|---|
| 1 | T1046 | attacker → web | nmap port scan |
| 2 | T1190 | attacker → web | Juice Shop login auth-bypass → auth token |
| 3 | T1078 | web → files | SSH login as `ops` |
| 4 | T1552.001 | web → files | read the stored `.pgpass` credential |
| 5 | T1005 | files → db | use it to read all 500 bank rows |

Output: `lab/out/campaign_<mode>_<ts>.jsonl` (+ a `_latest` pointer), one JSON object
per step with label, technique, src/dst, port, start/end timestamps, success and a
secret-free detail. This is the **ground-truth label source** for the Phase 4 detector.
The benign mode emits browsing, an internal file fetch and ordinary DB queries that
superficially resemble the attack, so the detector cannot win on "any cross-zone
traffic" alone. Secrets are never written to the log; lab credentials are weak by design.

### Detection (Phase 4)

```bash
uv pip install --python .venv scikit-learn numpy   # once
lab/scripts/capture.sh 6          # sensor on; 6 rounds of benign + attack campaigns
.venv/bin/python -m controller detect              # label, train, cross-validate, report
```

**Sensor.** `tcpdump` runs in the router's namespace and captures every inter-zone
packet to `lab/out/capture.pcap`. `controller/flows.py` parses the pcap by hand (no
scapy/libpcap) into bidirectional flow records with byte/packet counts and TCP flags.
*(Substitution, stated like the Caldera one: a Zeek/Suricata/Falco stack is the richer
option but is heavy under ARM emulation and needs host-sensor kernel access that
OrbStack blocked here; conntrack-style accounting was also blocked. A pcap at the
forwarding point is a real, self-contained network sensor giving the same flow
features. Falco-style host telemetry and a Zeek upgrade remain open options.)*

**Labels, independently.** The campaign logs (ground truth) and the sensor are
separate; `controller/detect.py` labels a flow malicious only if it overlaps an
attack step on the same responder IP+port+time. So the detector is never graded on
its own output — the risk the original README called "grading its own homework".

**Features.** Flow stats (bytes, packets, duration, rates, TCP flags) **plus
attack-graph context** (source/destination zone, zone distance, cross-zone, whether
the destination is a crown-jewel DB).

**Result (6 rounds, 444 flows, 24 attack).** 5-fold cross-validated: attack
precision 0.96, recall 1.00, F1 0.98; one benign flow in 420 flagged (a false
positive — the real cost that Phase 5/6 must account for). The benign set was
deliberately hardened to overlap the attack (legit SSH on port 22, a large 300-row
report query) after a first pass scored a suspicious 1.000 by leaking on the port.

**Honest caveats.** Small positive set (24 flows); trained and tested on lab traffic
only. Cross-dataset validation (UNSW-NB15 / CIC-IDS) and host-level (Falco) telemetry
are the stated next validation steps, not yet done.

### Self-healing (Phase 5)

```bash
.venv/bin/python -m controller defend            # one closed-loop healing episode
.venv/bin/python -m controller defend --no-heal  # baseline: detect but don't act
.venv/bin/python -m controller defend --ask      # require interactive human approval
.venv/bin/python -m controller reset             # restore the lab to a clean state
```

Real actions on the live lab (`controller/respond.py`), not a model of them:
quarantine a host in the router's nftables set (cuts established sessions too);
redeploy its container clean and re-apply its route; promote the hot standby so the
DB survives losing the primary's host. A human-in-the-loop `approve()` gate runs
before any action (`--ask` for an interactive prompt; otherwise auto-approve after a
stated SOC delay, which is recorded).

`controller/heal.py` runs the loop: sensor on → attack → detect from the independent
capture → quarantine the **attack-graph choke points** (`lab-web`, `lab-files`) →
fail the DB over → redeploy clean → verify by re-attacking → write
`lab/out/incident_*.json` with MTTD/MTTR.

First live episodes (2026-12-08):
* **baseline (`--no-heal`)**: attack detected in 2.15 s, but with no response the
  attacker reads all 500 bank rows.
* **healing**: detected in 2.33 s; after a 3 s approval the choke points were cut,
  the DB failed over to the standby (writable, 500 rows intact) and both hosts were
  rebuilt; **recovery complete ~8–9 s after detection**; the verification re-attack
  then failed at the web step — **contained, DB not reached**.

MTTR is detection→response-complete (the attacker is cut at quarantine); the
re-attack is confirmation, not counted. The one benign false positive from Phase 4
is the real cost this buys protection at.

### Evaluation (Phase 6)

```bash
.venv/bin/python -m controller evaluate --trials 5   # writes lab/out/evaluation.json
```

Runs N healing-on and N healing-off episodes, resetting between each. An episode only
counts if the attack **actually breached** the database (reached the 500 rows);
flaky runs where the exploit didn't land are retried, never scored — so healing is
never credited for an attack that failed on its own. Rates carry a Wilson 95%
interval, times a normal 95% interval.

Result (5 valid episodes per mode, 2026-12-08):

| | healing OFF | healing ON |
|---|---|---|
| attacker retains DB access | 100% [57–100%] | **0% [0–43%]** |
| detection rate | 100% | 100% |
| containment rate | — | 100% [57–100%] |
| mean time to detect | 1.60 s ±0.02 | 1.68 s ±0.08 |
| mean time to recover | — | 13.8 s ±1.54 |
| approval wait (SOC gate) | — | 3.01 s |

Honest reading: the intervals are wide (n=5) but the retains-access intervals do not
overlap. The metric is **post-incident containment / re-entry**, not first-packet
prevention: the attacker reads the DB once (that read triggers detection); healing then
cuts the path so it cannot return, baseline leaves it open. The 1 benign false positive
from Phase 4 is the standing cost.

### Live API (for the frontend)

```bash
.venv/bin/python -m controller serve            # http://127.0.0.1:8099/api/lab/...
```

Read-only JSON over the live lab (`controller/api.py`), separate from the simulator's
`backend/server.py`: `/status`, `/hosts` (live quarantine state), `/graph`, `/detector`,
`/incident`, `/incidents`, `/evaluation`. CORS open, GET only. Any frontend consumes this.

`controller serve` also serves `webui/` at `/` on the same origin — a **starter
dashboard** (`webui/index.html`, framework-free, auto-refreshes every 4 s) showing the
topology, attack paths, latest incident and the evaluation. It is a scaffold to redesign
freely: the data layer is a handful of `fetch("/api/lab/...")` calls, the UI is plain DOM.

Status: **Phases 0–6 done; backend complete.** Open: Phase 7 (new frontend on the live
API) and the Phase 4 cross-dataset / host-sensor (Falco) validation, both noted as
scope limits above, neither traded for footprint. Services: Juice Shop (`10.66.20.10:3000`), file server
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
