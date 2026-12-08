"""One closed-loop self-healing episode, end to end on the live lab:

  sensor on -> run the attack -> detect from the captured flows -> decide the
  response from the attack-graph choke points -> get approval -> quarantine,
  fail the database over, redeploy clean -> verify the path to the crown jewel
  is cut -> write an incident report with MTTD and MTTR in real seconds.

With --no-heal it runs the same attack and detection but takes no action, to show
the baseline (the attacker reaches the bank data). Phase 6 repeats this for stats.
"""
from __future__ import annotations

import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from . import campaign, detect, docker, respond

OUT = Path(__file__).resolve().parent.parent / "lab" / "out"
SENSOR = str(Path(__file__).resolve().parent.parent / "lab" / "scripts" / "sensor.sh")


def _now() -> float:
    return time.time()


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _chokepoints() -> list:
    ag = json.loads((OUT / "attack_graph.json").read_text())
    return ag.get("chokepoints", [])


def run_episode(heal: bool = True, auto_approve: bool = True, soc_delay: float = 3.0,
                verbose: bool = True) -> dict:
    if not (OUT / "detector.joblib").exists():
        raise SystemExit("no trained model: run lab/scripts/capture.sh then `controller detect` first")

    timeline = []

    def mark(event, **kw):
        timeline.append({"t": _iso(_now()), "event": event, **kw})
        if verbose:
            print(f"  {timeline[-1]['t']}  {event}  " + " ".join(f"{k}={v}" for k, v in kw.items()))

    print(f"=== self-healing episode (heal={heal}) ===")
    # start fresh: never let a previous run's capture leak into this episode
    (OUT / "capture.pcap").unlink(missing_ok=True)
    subprocess.run(["sh", SENSOR, "start"], capture_output=True, text=True)
    time.sleep(2)

    attack_start = _now()
    mark("attack_started")
    attack_res = campaign.run("attack", quiet=not verbose)
    subprocess.run(["sh", SENSOR, "stop"], capture_output=True, text=True)
    breached = attack_res.get("reached_db", False)
    mark("attack_outcome", reached_db=breached)

    # --- detection (from the independent sensor capture), this episode only ---
    hits = detect.classify_capture(since=attack_start)
    attack_hits = [h for h in hits if h["resp"] != h["orig"]]
    detected_at = None
    if attack_hits:
        detected_at = min(h["end"] for h in attack_hits)
        mttd = detected_at - attack_start
        mark("attack_detected", flows=len(attack_hits), mttd_s=round(mttd, 2),
             on=sorted({h["resp"] for h in attack_hits}))
    else:
        mark("no_detection")

    incident = {"generated_at": _iso(_now()), "heal": heal,
                "attack_start": _iso(attack_start),
                "attack_breached": breached,
                # an episode is only meaningful if the attack actually reached the
                # crown jewel: otherwise there is no breach to contain or to let stand
                "valid": breached,
                "detected": bool(attack_hits),
                "mttd_s": round(detected_at - attack_start, 2) if detected_at else None,
                "detections": attack_hits, "actions": [], "timeline": timeline}
    if not breached:
        mark("attack_did_not_breach", note="episode invalid; attacker never reached the DB")
        _save(incident)
        return incident

    if not heal:
        baseline = respond.verify_contained()  # with no action, this reaches the DB
        incident["baseline_reached_db"] = baseline["reached_db"]
        incident["retained_access"] = baseline["reached_db"]
        incident["contained"] = not baseline["reached_db"]
        mark("baseline_no_response", attacker_reached_db=baseline["reached_db"])
        _save(incident)
        return incident

    if not attack_hits:
        mark("nothing_to_heal")
        incident["contained"] = False
        incident["retained_access"] = True
        _save(incident)
        return incident

    # --- decide: quarantine the attack-graph choke points on the detected path ---
    targets = _chokepoints() or sorted({h["resp"] for h in attack_hits})
    mark("response_planned", quarantine=targets, failover="lab-db -> lab-db-replica")

    gate = respond.approve(f"quarantine {targets} + DB failover", auto_approve, soc_delay)
    incident["approval_wait_s"] = gate["wait_s"]
    mark("approval", **gate)
    if not gate["approved"]:
        mark("response_declined")
        incident["contained"] = False
        incident["retained_access"] = True
        _save(incident)
        return incident

    response_start = _now()
    for host in targets:
        incident["actions"].append(respond.quarantine(host))
        mark("quarantined", host=host)
    incident["actions"].append(respond.failover_db())
    mark("db_failed_over", standby_serving=incident["actions"][-1]["ok"])
    for host in targets:
        incident["actions"].append(respond.redeploy(host))
        mark("redeployed", host=host)

    # recovery time = detection -> response complete (the attacker was cut off at
    # quarantine; redeploy/failover finish the recovery). Verification is separate.
    response_done = _now()
    mttr = response_done - (detected_at or response_start)
    incident["mttr_s"] = round(mttr, 2)
    mark("response_complete", mttr_s=round(mttr, 2))

    # --- verify containment by re-attacking (confirmation, not counted in MTTR) ---
    v = respond.verify_contained()
    incident["actions"].append(v)
    contained = v["ok"]
    incident["contained"] = contained
    incident["retained_access"] = v["reached_db"]
    mark("verified", contained=contained, reached_db=v["reached_db"])

    _save(incident)
    if verbose:
        print(f"\n{'CONTAINED' if contained else 'NOT CONTAINED'}  "
              f"MTTD={incident['mttd_s']}s  MTTR={incident['mttr_s']}s")
    return incident


def _save(incident: dict) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    (OUT / f"incident_{stamp}.json").write_text(json.dumps(incident, indent=2))
    (OUT / "incident_latest.json").write_text(json.dumps(incident, indent=2))
