"""Human-in-the-loop SOC console.

In `auto` response mode the simulator contains every incident by itself, which makes
the defence look free and leaves the operator a spectator. In `manual` mode the
incident is handed to the analyst instead: they see the anomaly score and the
feature evidence -- never the ground truth -- and pick one of the plays below while
the adversary keeps moving.

Each play trades containment against availability, so there is no dominant choice:

* a full response contains a real intrusion but wrecks a healthy host
* dismissing is free and correct on a false alarm and catastrophic on a real one

Grading therefore compares the analyst against two reference players: the automatic
playbook (always a full response, so it is wrong on every false positive) and a
hindsight-perfect analyst (isolate every true positive, dismiss every false alarm).
"""
from __future__ import annotations

from typing import Dict, List, Optional

# ---------------------------------------------------------------- playable actions
PLAYS: Dict[str, dict] = {
    "escalate": {
        "label": "Full response",
        "short": "Full response",
        "blurb": "Isolate, block the source IP, firewall the predicted next hop, "
                 "pre-emptively patch it and cut back-end links.",
        "downtime": "host offline until rebuilt",
        "tone": "danger",
    },
    "isolate": {
        "label": "Isolate host only",
        "short": "Isolate",
        "blurb": "Quarantine this host and nothing else. Contains it, but leaves the "
                 "attacker's other routes open.",
        "downtime": "host offline until rebuilt",
        "tone": "warn",
    },
    "contain": {
        "label": "Firewall containment",
        "short": "Contain",
        "blurb": "Deny this host's route to the predicted target but leave it online. "
                 "No downtime; does not evict an attacker already inside.",
        "downtime": "none",
        "tone": "info",
    },
    "patch": {
        "label": "Patch and monitor",
        "short": "Patch",
        "blurb": "Close the open vulnerabilities and keep watching. Cheap, but an "
                 "attacker who already has a foothold keeps it.",
        "downtime": "none",
        "tone": "info",
    },
    "dismiss": {
        "label": "Dismiss as benign",
        "short": "Dismiss",
        "blurb": "Close the alert with no action. Free and correct on a false alarm; "
                 "hands a real intrusion an open run at the network.",
        "downtime": "none",
        "tone": "muted",
    },
}

PLAY_ORDER = ["escalate", "isolate", "contain", "patch", "dismiss"]

# Credit awarded per play, by whether the alert was really a compromise.
# Nothing here is visible to the analyst at decision time.
_CREDIT = {
    True:  {"escalate": 1.0, "isolate": 0.9, "contain": 0.5, "patch": 0.25, "dismiss": 0.0},
    False: {"escalate": 0.0, "isolate": 0.2, "contain": 0.6, "patch": 0.8, "dismiss": 1.0},
}

# What each play costs in availability, before host criticality and workload are
# applied. Quarantine takes the host out of service; the cheap plays do not.
# These are the same units the engine already uses for `stats["disruption"]`.
_OFFLINE = {"escalate": True, "isolate": True, "contain": False, "patch": False, "dismiss": False}
_FRICTION = {"escalate": 1.5, "isolate": 1.0, "contain": 0.4, "patch": 0.2, "dismiss": 0.0}


def cost_of(play: str, criticality: float, n_services: int) -> float:
    """Availability burned by one response.

    Taking a host off the network costs its criticality plus the business services it
    was carrying -- each one rides out a switchover outage and may land on an
    over-subscribed standby. A firewall rule or a patch costs only operational
    friction. This is why the automatic playbook, which quarantines every time, is
    not free even when it is right.
    """
    cost = _FRICTION[play]
    if _OFFLINE[play]:
        cost += 6.0 * criticality + 2.5 * n_services
    return round(cost, 2)


_VERDICT = {
    (True, "escalate"): ("correct", "Real intrusion, fully contained."),
    (True, "isolate"): ("correct", "Real intrusion contained, though the attacker's other routes stayed open."),
    (True, "contain"): ("partial", "Real intrusion only firewalled - the attacker kept its foothold on this host."),
    (True, "patch"): ("partial", "Real intrusion left online. Patching does not evict an attacker already inside."),
    (True, "dismiss"): ("miss", "Real intrusion dismissed. The adversary carried on unopposed."),
    (False, "escalate"): ("costly", "Healthy host torn down on a false alarm - the most expensive possible call."),
    (False, "isolate"): ("costly", "Healthy host quarantined on a false alarm; that is lost availability for nothing."),
    (False, "contain"): ("ok", "False alarm, but only a firewall rule was spent - no downtime."),
    (False, "patch"): ("ok", "False alarm handled without downtime; patching a clean host is harmless."),
    (False, "dismiss"): ("correct", "Correctly read as benign. No availability was spent."),
}


def options_for(inc: dict, host, predicted_label: Optional[str]) -> List[dict]:
    """The plays offered for one incident, annotated for the UI."""
    out = []
    for pid in PLAY_ORDER:
        p = PLAYS[pid]
        blurb = p["blurb"]
        if pid in ("escalate", "contain"):
            blurb = blurb.replace("the predicted next hop", f"the predicted next hop ({predicted_label})") \
                if predicted_label and pid == "escalate" else blurb
            if pid == "contain" and predicted_label:
                blurb = blurb.replace("the predicted target", predicted_label)
        out.append({
            "id": pid, "label": p["label"], "short": p["short"], "blurb": blurb,
            "downtime": p["downtime"], "tone": p["tone"],
            # a reminder of what this host is worth, which the analyst *is* allowed to see
            "stake": round(host.criticality, 2),
        })
    return out


class Scorecard:
    """Running record of the analyst's calls, plus the two reference players."""

    def __init__(self) -> None:
        self.calls: List[dict] = []

    # ------------------------------------------------------------------ recording
    def record(self, inc: dict, play: str, host, tick: int, waited: int,
               n_services: int = 0) -> dict:
        truly = bool(inc["true_positive"])
        verdict, why = _VERDICT[(truly, play)]
        call = {
            "tick": tick,
            "repeat": inc.get("repeat", 1),
            "node": inc["node"],
            "label": host.label,
            "play": play,
            "play_label": PLAYS[play]["short"],
            "score": inc["score"],
            "true_positive": truly,
            "credit": _CREDIT[truly][play],
            "verdict": verdict,
            "why": why,
            "waited": waited,
            "criticality": round(host.criticality, 2),
            "services": n_services,
            "cost": cost_of(play, host.criticality, n_services),
            # what the automatic playbook would have spent on this same alert
            "auto_cost": cost_of("escalate", host.criticality, n_services),
        }
        self.calls.append(call)
        return call

    # ------------------------------------------------------------------ reporting
    def to_dict(self) -> dict:
        """Containment and cost, reported separately.

        Collapsing security and availability into one number hides the trade-off that
        the whole project is about, so they stay on their own axes and the automatic
        playbook is scored on the identical queue for comparison.
        """
        n = len(self.calls)
        if not n:
            return {
                "handled": 0, "containment": None, "auto_containment": None,
                "cost": 0.0, "auto_cost": 0.0, "saved": 0.0,
                "correct": 0, "missed": 0, "needless": 0, "partial": 0,
                "true_positives": 0, "false_positives": 0,
                "avg_wait": None, "calls": [], "grade": None,
                "verdict_text": "No incidents triaged yet. Alerts will queue here for your decision.",
            }
        tp = sum(1 for c in self.calls if c["true_positive"])
        fp = n - tp
        containment = 100.0 * sum(c["credit"] for c in self.calls) / n
        # the automatic playbook: a full response on every alert, right or wrong
        auto_containment = 100.0 * (tp * _CREDIT[True]["escalate"]
                                    + fp * _CREDIT[False]["escalate"]) / n
        cost = sum(c["cost"] for c in self.calls)
        auto_cost = sum(c["auto_cost"] for c in self.calls)
        return {
            "handled": n,
            "true_positives": tp,
            "false_positives": fp,
            "containment": round(containment, 1),
            "auto_containment": round(auto_containment, 1),
            "cost": round(cost, 1),
            "auto_cost": round(auto_cost, 1),
            "saved": round(auto_cost - cost, 1),
            "correct": sum(1 for c in self.calls if c["verdict"] == "correct"),
            "partial": sum(1 for c in self.calls if c["verdict"] in ("partial", "ok")),
            "missed": sum(1 for c in self.calls if c["verdict"] == "miss"),
            "needless": sum(1 for c in self.calls if c["verdict"] == "costly"),
            "avg_wait": round(sum(c["waited"] for c in self.calls) / n, 1),
            "grade": _grade(containment, cost, auto_cost),
            "verdict_text": _summary(containment, auto_containment, cost, auto_cost,
                                     sum(1 for c in self.calls if c["verdict"] == "miss"),
                                     sum(1 for c in self.calls if c["verdict"] == "costly")),
            "calls": list(reversed(self.calls))[:20],
        }


def _grade(containment: float, cost: float, auto_cost: float) -> str:
    """Containment carries the grade; spending less than the machine earns a step up."""
    base = next((g for cut, g in ((90, 4), (80, 3), (70, 2), (55, 1), (0, 0)) if containment >= cut), 0)
    if containment >= 90 and auto_cost > 0 and cost < auto_cost * 0.7:
        base = min(base + 1, 5)
    return ["F", "D", "C", "B", "A", "A+"][base]


def _summary(containment: float, auto_containment: float, cost: float,
             auto_cost: float, missed: int, needless: int) -> str:
    if containment >= auto_containment - 2 and cost < auto_cost * 0.85:
        lead = (f"You contained {containment:.0f}% of the threat for {cost:.0f} availability "
                f"points, against the automatic playbook's {auto_containment:.0f}% for "
                f"{auto_cost:.0f} - the same security for {100 * (1 - cost / auto_cost):.0f}% "
                f"less disruption")
    elif containment < auto_containment - 2:
        lead = (f"You contained {containment:.0f}% against the playbook's "
                f"{auto_containment:.0f}%, spending {cost:.0f} availability points "
                f"to its {auto_cost:.0f}")
    else:
        lead = (f"You matched the playbook on containment ({containment:.0f}%) and spent "
                f"{cost:.0f} availability points to its {auto_cost:.0f}")
    tail = []
    if missed:
        tail.append(f"{missed} real intrusion(s) dismissed")
    if needless:
        tail.append(f"{needless} healthy host(s) taken down for nothing")
    if not missed and not needless:
        tail.append("no missed intrusions and no needless outages")
    return lead + "; " + "; ".join(tail) + "."
