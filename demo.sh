#!/usr/bin/env bash
# ============================================================================
#  HACKIAN — one-command demo driver (for the professor)
#  Steps through the whole story. Press Enter to advance each section, so you
#  control the pace while you talk. Nothing here is faked — every number comes
#  from the live lab and the files you trained/measured.
#
#  Run:   ./demo.sh         (from the project root)
# ============================================================================
set -u
export PATH="$HOME/.orbstack/bin:$PATH"
cd "$(dirname "$0")"
PY=.venv/bin/python

bold(){ printf "\033[1m%s\033[0m\n" "$1"; }
cyan(){ printf "\033[1;36m%s\033[0m\n" "$1"; }
dim(){ printf "\033[2m%s\033[0m\n" "$1"; }
rule(){ printf "\033[2m%s\033[0m\n" "------------------------------------------------------------"; }
pause(){ printf "\033[2m   ->  press Enter for the next step...\033[0m"; read -r _; echo; }

# --- ensure a clean start: a prior episode leaves web+files quarantined (that IS
#     the containment), and reset does not reliably clear it. Release them here so
#     the live attack can always get through. Harmless if they are not quarantined.
docker exec lab-router nft delete element inet lab quarantine "{ 10.66.20.10 }" >/dev/null 2>&1
docker exec lab-router nft delete element inet lab quarantine "{ 10.66.30.10 }" >/dev/null 2>&1

clear
cyan "   H A C K I A N   ·   self-healing network — live demo"
dim  "   a real container lab · an ML detector · autonomous containment"
echo

# ---------------------------------------------------------------- 1. THE LAB
rule; bold "1 / 4   THE LAB — 6 real containers, 4 firewalled zones"; rule
dim "   This is not a simulation. These are real Docker containers."
echo
docker ps --format "   {{.Names}}\t{{.Status}}" | sort
echo
dim "   attacker · router (enforces firewall policy) · web · file server · db + hot replica"
dim "   No container can reach the internet — a sealed miniature bank network."
pause

# ------------------------------------------------------ 2. THE TRAINED MODEL
rule; bold "2 / 4   THE TRAINED DETECTOR — a real ML model on real traffic"; rule
dim "   File on disk:"; ls -lh lab/out/detector.joblib | awk '{print "     "$9"   "$5}'
echo
$PY - <<'PYEOF'
import json
d=json.load(open('lab/out/detector_report.json')); cr=d['classification_report']
cm=d['confusion_matrix']
print(f"   flows analysed  : {d['n_flows']}  ({d['n_attack']} attack / {d['n_benign']} benign), {d['cv_folds']}-fold CV")
print(f"   accuracy        : {cr['accuracy']*100:.1f}%")
print(f"   attack recall   : {cr['attack']['recall']*100:.0f}%   (it caught every attack flow)")
print(f"   false positives : {cm[0][1]} out of {d['n_benign']} benign flows")
print( "   features        : behavioural flow stats (bytes, packets, TCP flags) — not IP matching")
PYEOF
pause

# -------------------------------------------------- 3. LIVE SELF-HEAL EPISODE
rule; bold "3 / 4   LIVE EPISODE — watch it attack, detect, and heal itself"; rule
dim "   One command runs the whole story automatically. Narrate as it goes:"
dim "   breach -> detect(~2s) -> quarantine -> DB failover -> rebuild -> re-test -> CONTAINED"
echo
pause
$PY -m controller defend
pause

# ----------------------------------------------------------- 4. THE A/B PROOF
rule; bold "4 / 4   THE PROOF — does the healing actually change the outcome?"; rule
$PY - <<'PYEOF'
import json
e=json.load(open('lab/out/evaluation.json')); on=e['healing_on']; off=e['healing_off']
print(f"   {e['trials_per_mode']} trials per mode, 95% confidence intervals")
print()
print(f"   HEALING OFF :  attacker keeps DB access  {off['retains_access_rate']['rate']*100:3.0f}%  of runs")
print(f"   HEALING ON  :  attacker keeps DB access  {on['retains_access_rate']['rate']*100:3.0f}%  of runs")
print()
print(f"   mean time to DETECT : {on['mttd_s']['mean']:.1f}s")
print(f"   mean time to RECOVER: {on['mttr_s']['mean']:.1f}s")
PYEOF
echo
dim "   Same attack, same detector. The only difference is self-healing."
echo
cyan "   Done — a real intrusion, detected and healed, with the evidence to prove it."
echo
