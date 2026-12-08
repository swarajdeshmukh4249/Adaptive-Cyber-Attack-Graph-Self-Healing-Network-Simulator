# Frontend build spec — SOC command-center UI

A build blueprint for the submission UI. You build; this is the reference.
The backend is done and stable — this is a **pure presentation layer** over the
live API (`python -m controller serve`, http://127.0.0.1:8099). No backend risk.

Design read we're going for: a **Security Operations Center (SOC) wall** — dark,
high-contrast, neon accents, a live-animating attack graph, telemetry that moves.
Two tabs: a cinematic **Attack Story** for the presentation, and a **Live Monitor**
for free exploration.

---

## 1. Stack

```bash
npm create vite@latest soc-ui -- --template react
cd soc-ui
npm i gsap cytoscape react-countup
# optional flourish: npm i @tsparticles/react @tsparticles/engine
```

| Need | Library | Why |
|---|---|---|
| App + build | React + Vite | fast HMR, trivial to deploy static |
| Attack graph | **Cytoscape.js** | real graph layout, animatable edges/nodes |
| Choreographed animation | **GSAP** (+ timeline) | scripts the Attack Story stage-by-stage |
| Counters (MTTD/MTTR/flows) | react-countup or GSAP | numbers that tick up |
| Terminal panel (optional) | xterm.js | stream the real attack commands |

Keep it a separate app folder (e.g. `soc-ui/`). Don't touch `frontend/` or `webui/`.
Build output can later be copied into `webui/` so `controller serve` serves it, or
run `npm run dev` beside the API during the demo.

---

## 2. Design tokens (SOC theme)

```css
:root {
  /* surfaces — near-black, cool */
  --bg:        #070b10;
  --panel:     #0e151d;
  --panel-2:   #131c26;
  --line:      #1f2d3a;
  /* ink */
  --ink:       #e8f0f7;
  --dim:       #7d90a6;
  /* semantic — the red->blue narrative */
  --red:       #ff3b5c;   /* attacker / threat / not-contained */
  --red-glow:  #ff3b5c66;
  --blue:      #38bdf8;    /* defender / healing / telemetry */
  --cyan:      #22d3ee;
  --green:     #10e0a0;    /* healthy / contained */
  --amber:     #f5b53d;    /* warning / in-progress */
  --violet:    #8b5cf6;    /* crown jewel / goal */
}
```

- **Fonts:** UI in *Inter* or *Geist*; numbers/telemetry/terminal in a mono
  (*JetBrains Mono*, *IBM Plex Mono*, *Geist Mono*). Mono on metrics reads "instrument".
- **Glow:** accent elements get `box-shadow: 0 0 20px var(--red-glow)` etc. Sparingly.
- **Motion:** 150-250ms ease for UI; GSAP timelines for the story. Respect
  `prefers-reduced-motion`.
- Don't rainbow it. Red = offense, blue/cyan = defense, green = safe, violet = the
  crown jewel. That color grammar *is* the explanation.

---

## 3. The API contract (what you fetch)

Base: `http://127.0.0.1:8099`. All GET, all JSON, CORS open. Shapes below are real.

### `GET /api/lab/status`  — live, poll every 2-4s
```jsonc
{ "containers_up": 5,
  "quarantined": ["lab-files"],          // names currently cut off
  "db_primary": "lab-db",                 // flips to lab-db-replica after failover
  "hosts": [ { "name":"lab-web", "ip":"10.66.20.10", "zone":"dmz",
               "service":"web-shop", "quarantined":false }, ... ] }
```
Zones, in order: `attacker -> dmz -> internal -> secure`.

### `GET /api/lab/graph` — the attack graph
```jsonc
{ "hosts":[...], "findings":[...], "chokepoints":["lab-web","lab-files"],
  "paths":[ { "probability":0.726,
              "nodes":["exec:lab-attacker","exec:lab-web","exec:lab-files",
                       "access:lab-db:5432","goal"],
              "steps":[ { "src":"exec:lab-attacker","dst":"exec:lab-web",
                          "p":0.9, "technique":"T1190",
                          "finding":"F02", "p_source":"analyst prior" }, ... ] } ],
  "most_probable": {...} }
```
Use `paths[0]` as the hero path. `nodes` drive the Cytoscape layout; `steps` carry
the **MITRE technique IDs** — show them on the edges. `chokepoints` are the edges/nodes
to visibly **sever** during healing.

### `GET /api/lab/incident` — most recent episode
```jsonc
{ "heal":true, "attack_breached":true, "valid":true,
  "detected":true, "mttd_s":1.7, "contained":true, "retained_access":false,
  "timeline":[ { "t":"...Z", "event":"attack_started" },
               { "event":"attack_outcome", "reached_db":true },
               { "event":"attack_detected", "flows":4, "mttd_s":1.6,
                 "on":"lab-db,lab-files,lab-web" },
               { "event":"approval", ... }, { "event":"quarantine", ... },
               { "event":"failover", ... }, { "event":"verify", ... } ] }
```
The `timeline` is your story spine for the "replay last incident" view.

### `GET /api/lab/evaluation` — the headline proof
```jsonc
{ "trials_per_mode":5,
  "healing_on":  { "retains_access_rate":{"rate":0.0,"lo":0,"hi":0.434},
                   "detection_rate":{"rate":1.0,...}, "containment_rate":{...},
                   "mttd_s":{"mean":1.68,"ci95":0.08}, "mttr_s":{"mean":13.8,"ci95":1.54} },
  "healing_off": { "retains_access_rate":{"rate":1.0,"lo":0.566,"hi":1}, ... } }
```
`retains_access_rate` off (100%) vs on (0%) is the money metric. Render as two big
dials/bars with the 95% intervals as whiskers.

### `GET /api/lab/detector` — ML panel
```jsonc
{ "n_flows":444, "n_attack":24,
  "classification_report":{ "attack":{"precision":0.96,"recall":1.0,"f1-score":0.98}, ... },
  "feature_importance":{ "feat":0.21, ... } }
```

### Also available: `GET /api/lab/hosts`, `GET /api/lab/incidents` (list).

> **Gap to fill (ask me):** the step-by-step attack with per-step MITRE techniques and
> timestamps lives in `lab/out/campaign_attack_latest.jsonl`, which is **not yet an
> endpoint**. For the Attack Story you'll want it. I can add `GET /api/lab/campaign`
> in ~5 min — say the word. Until then, drive the story from `graph.paths[0].steps`
> (has the techniques) + `incident.timeline` (has the timing + response).

---

## 4. Tab A — "Attack Story" (the centerpiece)

A GSAP timeline that narrates one full kill-chain + heal, stage by stage. A **Play**
button; each stage highlights the relevant graph node/edge, shows the MITRE label, and
advances a left-side step rail. Ideal: a Play that POSTs a real run — but the API is
GET-only today, so for v1 **replay** the latest `incident` + `graph` (run
`controller defend` in a terminal first, then Play animates the result). (If you want a
real in-UI trigger, I can add a POST endpoint — ask.)

Stage choreography (map each to graph step / timeline event):

| # | Stage | Label to show | Visual |
|---|---|---|---|
| 1 | Recon | `T1046 · Network Service Discovery` | attacker node pulses, scan ring over DMZ |
| 2 | Initial access | `T1190 · Exploit Public-Facing App` | red packet attacker->web, web turns red |
| 3 | Lateral movement | `T1078 · Valid Accounts (SSH)` | red edge web->files |
| 4 | Credential access | `T1552.001 · Creds in Files (.pgpass)` | key icon pops on files |
| 5 | Exfiltration | `T1005 · Data from Local System` | red packet files->db, **500 rows** read, db flashes violet |
| 6 | **DETECT** | `MTTD 1.6s` counter | blue sweep across graph, sensor node lights |
| 7 | SOC approval | `SOC gate · 3.0s` | amber gate, countdown |
| 8 | **Contain** | `Quarantine chokepoint` | chokepoint edge **snaps**, host goes grey/dashed |
| 9 | Failover | `Promote hot standby` | db-primary badge flips lab-db -> lab-db-replica |
| 10 | Recover + verify | `MTTR 13.8s · re-attack blocked` | green sweep, "CONTAINED" stamp |

Close on a full-screen **off vs on** reveal (100% -> 0% retained access).

Use one GSAP `timeline()`; each stage is `.to()` calls + a label. Scrub bar = the
timeline's `progress()`. This is what makes it feel like a product, not a webpage.

---

## 5. Tab B — "Live Monitor"

Always-on SOC wall, polling `/status` every 2-4s. You trigger attacks from a terminal;
the wall reacts live.

Layout (CSS grid):
- **Hero:** the Cytoscape attack graph, zones as columns/lanes, hosts as nodes. Live:
  quarantined hosts go grey+dashed; `db_primary` badge follows failover.
- **Right rail:** telemetry — detector precision/recall gauge, flow counter, MTTD/MTTR
  from the latest incident, a live incident ticker (`/incidents`).
- **Top strip:** status pills (hosts up, quarantined count, DB primary) + a red/blue
  "posture" indicator.
- Optional: xterm.js panel tailing the attack (cosmetic — pipe campaign JSONL).

The existing `webui/index.html` already does the *data* version of this plainly — read
it as the wiring reference, then rebuild the presentation.

---

## 6. Vocabulary to surface (for the professor)

Put these in labels, tooltips, and the narration so the terms appear naturally:

- **MITRE ATT&CK** technique IDs (T1190, T1078, T1552.001, T1005, T1046) — already in data
- **Kill chain**, **lateral movement**, **initial access**, **exfiltration**
- **Crown jewel** (the bank DB), **blast radius**, **attack surface**
- **Chokepoint** (cut one edge, break every path — this is your graph-theory hook)
- **Detection** -> **MTTD**, **Recovery** -> **MTTR**, **closed-loop remediation**
- **Red team / Blue team**, **SOC**, **approval gate / human-in-the-loop**
- **EPSS / CVSS / NVD CVE** (vuln scoring — from the graph findings)
- **Streaming replica / hot standby failover** (the DB resilience story)
- **Containment vs prevention** — be precise: this system *contains and denies re-entry
  post-breach*, it doesn't claim first-packet prevention. Saying so is a maturity signal.

One-line pitch for the opening slide/hero:
> *A live, containerized network that detects a real multi-stage intrusion with an ML
> flow classifier and autonomously contains it — quarantining the attack's chokepoint
> and failing over the crown-jewel database — then proves it by re-attacking. Not a
> simulation: real services, real exploits, real nftables/Postgres response.*

---

## 7. Build order

1. Vite app + design tokens + fonts + two-tab shell.
2. `useLab()` hook: fetch all endpoints, poll `/status`. (Copy shapes from section 3.)
3. Live Monitor first (static-ish) — get the Cytoscape graph + telemetry rendering.
4. Wire live polling; verify quarantine/failover update the graph (run `controller
   defend` and watch).
5. Attack Story: build the GSAP timeline over `graph.paths[0].steps` + `incident.timeline`.
6. Polish: glow, transitions, reduced-motion, the off-vs-on finale.
7. (Optional, ask me) add `/api/lab/campaign` for true step data, and/or a POST to
   trigger a live run from the Play button.

---

## 8. What I can do as you build (advisor role)

- Add the `/api/lab/campaign` endpoint and/or a `POST /api/lab/run` trigger.
- Hand you ready Cytoscape element-builders / a GSAP timeline skeleton from the real shapes.
- Review your components, debug the data wiring, tune the animation timing.
- Explain any endpoint field or any cybersec term for the write-up.

Ping me per step — I'll keep the backend stable and feed you exactly what each view needs.
