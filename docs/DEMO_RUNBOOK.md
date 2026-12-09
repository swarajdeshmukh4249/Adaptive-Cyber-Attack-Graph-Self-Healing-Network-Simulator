# Demo Runbook — Self-Healing Network (for the professor)

**The claim you are proving:** *A real network detects an intrusion and heals itself —
and I measured that the healing actually changes the outcome.*

**Total time:** ~6 minutes + questions. **Audience:** professor / evaluator.
**Golden rule:** lead with the system and the numbers; the mirage website is the frame, not the headline.

### Easiest path: one command
From the project root, run **`./demo.sh`**. It walks all four beats below — the containers,
the trained model, the live self-healing episode, and the A/B proof — pausing between each so
you press Enter when you're ready to move on. You just talk over it. The manual steps below are
for when you want finer control or something needs a fallback.

---

## 0. Pre-flight (do this 10 min before, NOT in front of them)

```bash
cd ~/Projects/Adaptive-Cyber-Attack-Graph-Self-Healing-Network-Simulator
export PATH="$HOME/.orbstack/bin:$PATH"

# 1. Lab is up? Expect 6 containers (attacker, router, web, files, db, db-replica)
docker ps --format "{{.Names}}\t{{.Status}}"
# If not up:  docker compose -f lab/compose.yaml up -d --build --wait && lab/scripts/netinit.sh

# 2. Reset the lab to a clean pre-incident state (so the live run is honest)
.venv/bin/python -m controller reset
#   CRITICAL: a prior episode leaves web+files QUARANTINED (that is the containment),
#   and reset does NOT reliably clear it — so the next attack can't get through and
#   the demo "fails". Always release them before demoing (harmless if already clear):
docker exec lab-router nft delete element inet lab quarantine "{ 10.66.20.10 }" 2>/dev/null
docker exec lab-router nft delete element inet lab quarantine "{ 10.66.30.10 }" 2>/dev/null
#   (./demo.sh does this automatically at startup — only needed for the manual path.)
#
#   NOTE: reset may print  ok: False  web_ready: False  — this is a KNOWN false negative.
#   reset's internal readiness probe spins up a fresh container each poll and is too slow
#   to hit its "2 successes in a row" streak; the app is actually fine. Verify the TRUTH with:
docker exec lab-attacker sh -c \
  'curl -s -m8 -H "Content-Type: application/json" \
   -d "{\"email\":\"'"'"' OR true--\",\"password\":\"x\"}" \
   http://10.66.20.10:3000/rest/user/login' | grep -q authentication \
   && echo "LAB READY (web is exploitable)" || echo "wait ~30s and re-check"

# 3. Dashboard/site is serving?  (background server already runs on :8099)
open http://127.0.0.1:8099/mirage.html

# 4. Dry-run ONE episode privately — THIS is the real green light, not reset's ok flag
.venv/bin/python -m controller defend        # expect: CONTAINED  MTTD≈2s  MTTR≈16s
#   (after this, the lab is fine to demo on as-is; a fresh reset is optional)
```

> **The one rule:** trust `defend` returning **CONTAINED** as "ready", not reset's `ok` flag.
> If the LAB READY check above prints the exploit line, you are good to go.

Have **two terminal windows** ready: one in this folder, one for the dashboard/browser.

---

## 1. Framing (15s)
Open `http://127.0.0.1:8099/mirage.html`.
> "This is an autonomous, self-healing network defense. Behind this site is a real
> container lab — let me show you the actual system."

Scroll past the intro to the six 'mirages'. Say:
> "These six stages — Breach, Watch, Quarantine, Failover, Healing, Proof — are the
> exact lifecycle of a real attack-and-recovery. Let me run that for real."

## 2. "It's real" (30s)  — terminal
```bash
docker ps --format "{{.Names}}\t{{.Status}}"
```
> "Six real Docker containers: an attacker box, a router that enforces firewall policy,
> a web app, a file server, and a database with a hot replica. Four firewalled zones.
> No host can reach the internet — this is a sealed miniature bank network."

## 3. The live self-healing episode (2 min) — the core
```bash
.venv/bin/python -m controller defend
```
Narrate as the lines appear:
- **Attack (T1046 -> T1190 -> T1078 -> T1552.001 -> T1005):** "The attacker scans the web
  server, bypasses its login to get a foothold, SSHes into the file server, steals a
  database password from a config file, and reads 500 rows of customer accounts.
  `reached_db=True` — **that's the breach we're preventing.**"
- **Detect (`mttd_s~=2`):** "The ML sensor flags it in ~2 seconds — on the anomaly score
  alone. It never sees the ground truth, so it's an honest detector."
- **Respond:** "It plans and executes: quarantine the two compromised hosts at the router
  firewall, fail the database over to its replica so the business stays up, and rebuild
  the hacked machines clean. Recovered in ~16 seconds."
- **Proof (`CONTAINED reached_db=False`):** "It re-runs the *same* attack — the foothold
  step now FAILS. The attacker can no longer get in. **Contained.**"

## 4. The scientific proof — A/B (90s)
```bash
cat lab/out/evaluation.json        # or: .venv/bin/python -m controller evaluate --trials 5
```
Say the headline:
> "I ran this 5 times with healing OFF and 5 times with healing ON.
> **Healing off: the attacker keeps database access 100% of the time.**
> **Healing on: 0%.** Same attack, same detector. Mean time to detect ~1.7s,
> mean time to recover ~14s, reported with 95% confidence intervals."

Add the honesty line (this *scores points*):
> "With only 5 trials the confidence intervals are wide, so I'm claiming the direction,
> not a precise rate — I'd want 30+ trials and more attack variety to tighten them."

## 5. Design + limits (60s)
One sentence on architecture:
> "Three parts: a **controller** that talks to the lab only through the Docker CLI, an
> **ML detector** trained on real captured traffic, and **response playbooks** gated by
> human approval. The simulator is kept as a fast 'what-if' mode."

Then volunteer the limitations before they ask (see cheat-sheet below).

## 6. Close (15s)
Back to the dashboard/site showing the healed state.
> "So: a real intrusion, detected and healed autonomously, with the evidence to show the
> healing is what made the difference."

---

## Question cheat-sheet (pre-empt these)

| They ask | You say |
|---|---|
| "Is the sample big enough?" | "No — 5 trials, 24 attack flows. CIs are wide; the 0%-vs-100% gap is the signal. More trials = future work." |
| "Does the detector generalize?" | "It's trained and tested in this topology, so it generalizes *within* this lab. Cross-network generalization is future work." |
| "What is it detecting — just the attacker's IP?" | "No — behavioral flow features (byte/packet counts, TCP flags). I deliberately made 3 benign activities look almost identical to attacks so it can't cheat; that's why accuracy is a realistic number, not a suspicious 100%." |
| "Is the healing real or a canned animation?" | "Real — you watched it quarantine containers at the router and fail the DB over to the replica live, then re-test and fail the attack." |
| "Can you reproduce it?" | "Yes — one command brings the lab up, one runs the episode, one resets it." |
| "Why does the detector isolate healthy hosts sometimes?" | "Because it acts on the anomaly score alone, not ground truth — so false positives cost real availability, which I count against a budget. That's the honest trade-off." |

---

## If something breaks mid-demo (fallback)
- **An episode comes back `not contained`:** `python -m controller reset` and rerun once.
  If still flaky, switch to: `cat lab/out/incident_latest.json` (a known-good past run) and
  `cat lab/out/evaluation.json` — the recorded results stand on their own.
- **A container is unhealthy:** `docker compose -f lab/compose.yaml up -d --wait` then `reset`.
- **Total lab failure:** fall back to the simulator — `python3 main.py --headless` runs the
  whole attack/heal/A-B in pure Python with no Docker.
- **Worst case:** play the screen recording you made earlier. Always have it on the desktop.

## The numbers to memorize
- Detector: high accuracy, 100% attack recall, 444 real flows (on this lab).
- Episode: **MTTD ~= 2s, MTTR ~= 14-16s.**
- A/B: breach rate **100% without healing -> 0% with healing** (5 trials each, 95% CIs).
