"""Phase 6: repeat the healing-on and healing-off episodes and report the
headline numbers with uncertainty.

Honest framing of what an episode measures: the attacker always completes an
initial breach (reaches the DB once) before anything is detected — that initial
read is what triggers detection. The metric is therefore **post-incident
containment**: after the response, can the attacker still reach the crown jewel?
  healing off -> yes, every time (the path is untouched)
  healing on  -> no, if the response cut the choke points
Reported alongside MTTD, MTTR and the approval wait, each with a 95% interval.
This measures dwell time and re-entry, not first-packet prevention.
"""
from __future__ import annotations

import json
import math
import statistics
from datetime import datetime, timezone
from pathlib import Path
from typing import List

from . import heal, respond

OUT = Path(__file__).resolve().parent.parent / "lab" / "out"


def _mean_ci(xs: List[float]) -> dict:
    xs = [x for x in xs if x is not None]
    if not xs:
        return {"n": 0, "mean": None, "ci95": None}
    m = statistics.mean(xs)
    if len(xs) < 2:
        return {"n": len(xs), "mean": round(m, 2), "ci95": None}
    se = statistics.stdev(xs) / math.sqrt(len(xs))
    return {"n": len(xs), "mean": round(m, 2), "ci95": round(1.96 * se, 2),
            "lo": round(m - 1.96 * se, 2), "hi": round(m + 1.96 * se, 2)}


def _rate_ci(bools: List[bool]) -> dict:
    n = len(bools)
    if n == 0:
        return {"n": 0, "rate": None}
    k = sum(1 for b in bools if b)
    p = k / n
    # Wilson 95% interval (sound for small n and p near 0 or 1)
    z = 1.96
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / denom
    return {"n": n, "rate": round(p, 3), "lo": round(max(0, centre - half), 3),
            "hi": round(min(1, centre + half), 3)}


def _episodes(heal_on: bool, trials: int, soc_delay: float) -> List[dict]:
    """Collect `trials` VALID episodes (attack actually breached). Flaky episodes
    where the attack failed to land are retried, not counted — a failed attack is
    not evidence either way, so including it would bias the result."""
    out = []
    attempts = 0
    max_attempts = trials * 3
    while len(out) < trials and attempts < max_attempts:
        attempts += 1
        tag = "heal" if heal_on else "baseline"
        print(f"  [{tag} {len(out) + 1}/{trials}] reset + episode (attempt {attempts}) ...", flush=True)
        respond.reset_lab()
        inc = heal.run_episode(heal=heal_on, auto_approve=True, soc_delay=soc_delay, verbose=False)
        if not inc.get("valid"):
            print("      skipped: attack did not breach (flaky) — retrying", flush=True)
            continue
        out.append(inc)
        print(f"      detected={inc.get('detected')} mttd={inc.get('mttd_s')} "
              f"contained={inc.get('contained')} retained_access={inc.get('retained_access')}", flush=True)
    if len(out) < trials:
        print(f"  WARNING: only {len(out)}/{trials} valid {('heal' if heal_on else 'baseline')} "
              f"episodes after {attempts} attempts", flush=True)
    return out


def run(trials: int = 5, soc_delay: float = 3.0) -> int:
    if not (OUT / "detector.joblib").exists():
        print("no trained model: run lab/scripts/capture.sh then `controller detect` first")
        return 1

    print(f"=== evaluation: {trials} healing episodes + {trials} baseline episodes ===")
    on = _episodes(True, trials, soc_delay)
    off = _episodes(False, trials, soc_delay)

    summary = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "trials_per_mode": trials, "soc_delay_s": soc_delay,
        "healing_on": {
            "detection_rate": _rate_ci([e["detected"] for e in on]),
            "containment_rate": _rate_ci([e.get("contained", False) for e in on]),
            "retains_access_rate": _rate_ci([e.get("retained_access", True) for e in on]),
            "mttd_s": _mean_ci([e.get("mttd_s") for e in on]),
            "mttr_s": _mean_ci([e.get("mttr_s") for e in on]),
            "approval_wait_s": _mean_ci([e.get("approval_wait_s") for e in on]),
        },
        "healing_off": {
            "detection_rate": _rate_ci([e["detected"] for e in off]),
            "retains_access_rate": _rate_ci([e.get("retained_access", True) for e in off]),
            "mttd_s": _mean_ci([e.get("mttd_s") for e in off]),
        },
    }
    (OUT / "evaluation.json").write_text(json.dumps(summary, indent=2))
    _print(summary)
    print(f"\nwrote {OUT / 'evaluation.json'}")
    return 0


def _print(s: dict) -> None:
    on, off = s["healing_on"], s["healing_off"]

    def rate(r):
        return "n/a" if r["rate"] is None else f"{r['rate'] * 100:.0f}%  [{r['lo'] * 100:.0f}-{r['hi'] * 100:.0f}%]"

    def mean(m):
        if m["mean"] is None:
            return "n/a"
        return f"{m['mean']}s" + (f" ±{m['ci95']}" if m.get("ci95") is not None else "")

    print("\n                                   healing OFF            healing ON")
    print(f"  attacker retains DB access   {rate(off['retains_access_rate']):<22} {rate(on['retains_access_rate'])}")
    print(f"  detection rate               {rate(off['detection_rate']):<22} {rate(on['detection_rate'])}")
    print(f"  containment rate             {'n/a':<22} {rate(on['containment_rate'])}")
    print(f"  mean time to detect          {mean(off['mttd_s']):<22} {mean(on['mttd_s'])}")
    print(f"  mean time to recover         {'n/a':<22} {mean(on['mttr_s'])}")
    print(f"  approval wait (SOC gate)     {'n/a':<22} {mean(on['approval_wait_s'])}")
