"""Phase 4 detector: label the captured flows from the campaign logs, add
attack-graph context as features, train a classifier, and report honest metrics.

Labelling: a flow is malicious if it overlaps in time with an attack-labelled
campaign step on the same responder IP and port; benign if it overlaps a benign
step; otherwise it is lab background (e.g. DB replication) and counts as benign.
The campaign logs (ground truth) and the sensor are independent, so the detector
is not graded on its own output.
"""
from __future__ import annotations

import glob
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .flows import Flow, parse_pcap

OUT = Path(__file__).resolve().parent.parent / "lab" / "out"
ZONES = {"attacker": 0, "dmz": 1, "internal": 2, "secure": 3}
CROWN = {"core-db", "core-db-standby"}

FEATURES = ["proto", "resp_port", "duration", "orig_pkts", "orig_bytes", "resp_pkts",
            "resp_bytes", "total_bytes", "total_pkts", "bytes_ratio", "mean_pkt_size",
            "pkts_per_sec", "syns", "fins", "rsts", "src_zone", "dst_zone",
            "zone_distance", "cross_zone", "dst_is_crown_jewel"]


def _ts(s: str) -> float:
    # campaign timestamps are UTC; pin the zone so epoch conversion is not local-shifted
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()


def _host_meta() -> Tuple[Dict[str, dict], Dict[str, str]]:
    """host info and ip->zone, from the saved attack graph (offline, reproducible)."""
    ag = json.loads((OUT / "attack_graph.json").read_text())
    ip_zone = {h["ip"]: h["zone"] for h in ag["hosts"]}
    ip_service = {h["ip"]: h.get("service", "") for h in ag["hosts"]}
    return {"ip_service": ip_service}, ip_zone


def _events() -> List[dict]:
    evs = []
    for path in glob.glob(str(OUT / "campaign_*_[0-9]*.jsonl")):
        for line in open(path):
            if line.strip():
                e = json.loads(line)
                e["_start"], e["_end"] = _ts(e["started"]), _ts(e["ended"])
                evs.append(e)
    return evs


def label_flow(fl: Flow, events: List[dict], slack: float = 3.0) -> Optional[str]:
    """attack | benign | None(=background benign). Matches on responder ip+port+time."""
    best = None
    for e in events:
        if e["dst_ip"] != fl.resp_ip or e["port"] != fl.resp_port:
            continue
        if fl.end < e["_start"] - slack or fl.start > e["_end"] + slack:
            continue
        if e["label"] == "attack":
            return "attack"
        best = "benign"
    return best


def featurize(fl: Flow, ip_zone: Dict[str, str], ip_service: Dict[str, str]) -> List[float]:
    total_b = fl.orig_bytes + fl.resp_bytes
    total_p = fl.orig_pkts + fl.resp_pkts
    sz = ZONES.get(ip_zone.get(fl.orig_ip, ""), -1)
    dz = ZONES.get(ip_zone.get(fl.resp_ip, ""), -1)
    return [
        fl.proto, fl.resp_port, round(fl.duration, 3), fl.orig_pkts, fl.orig_bytes,
        fl.resp_pkts, fl.resp_bytes, total_b, total_p,
        round(fl.resp_bytes / fl.orig_bytes, 3) if fl.orig_bytes else 0.0,
        round(total_b / total_p, 2) if total_p else 0.0,
        round(total_p / fl.duration, 2) if fl.duration > 0.05 else float(total_p),
        fl.syns, fl.fins, fl.rsts, sz, dz,
        (dz - sz) if sz >= 0 and dz >= 0 else 0,
        int(sz != dz), int(ip_service.get(fl.resp_ip, "") in CROWN),
    ]


def build_dataset() -> Tuple[list, list, list]:
    meta, ip_zone = _host_meta()
    ip_service = meta["ip_service"]
    events = _events()
    flows = parse_pcap(str(OUT / "capture.pcap"))
    X, y, rows = [], [], []
    for fl in flows:
        lab = label_flow(fl, events)
        label = 1 if lab == "attack" else 0
        X.append(featurize(fl, ip_zone, ip_service))
        y.append(label)
        rows.append({"orig_ip": fl.orig_ip, "resp_ip": fl.resp_ip, "resp_port": fl.resp_port,
                     "label": lab or "background", "y": label})
    return X, y, rows


def classify_capture(since: Optional[float] = None) -> List[dict]:
    """Load the saved model and classify the flows in the current capture.

    Returns one row per flow predicted malicious, with the hosts, port and the
    time the flow ended (used as the detection timestamp). When `since` is given
    (epoch seconds), flows that ended before it are ignored, so a stale capture
    from an earlier run can never produce a phantom detection.
    """
    import joblib
    import numpy as np
    bundle = joblib.load(OUT / "detector.joblib")
    clf = bundle["model"]
    meta, ip_zone = _host_meta()
    ip_service = meta["ip_service"]
    ip_host = _ip_host()
    flows = parse_pcap(str(OUT / "capture.pcap"))
    if since is not None:
        flows = [f for f in flows if f.end >= since - 1.0]
    if not flows:
        return []
    X = np.array([featurize(f, ip_zone, ip_service) for f in flows], float)
    pred = clf.predict(X)
    hits = []
    for fl, p in zip(flows, pred):
        if int(p) == 1:
            hits.append({"orig": ip_host.get(fl.orig_ip, fl.orig_ip),
                         "resp": ip_host.get(fl.resp_ip, fl.resp_ip),
                         "resp_port": fl.resp_port, "end": fl.end,
                         "resp_bytes": fl.resp_bytes})
    return hits


def _ip_host() -> Dict[str, str]:
    ag = json.loads((OUT / "attack_graph.json").read_text())
    return {h["ip"]: h["name"] for h in ag["hosts"]}


def train_and_report() -> int:
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import classification_report, confusion_matrix
    from sklearn.model_selection import StratifiedKFold, cross_val_predict

    X, y, rows = build_dataset()
    n_attack = sum(y)
    print(f"flows: {len(y)}  attack: {n_attack}  benign: {len(y) - n_attack}")
    if n_attack < 3 or len(y) - n_attack < 3:
        print("not enough of each class yet: run lab/scripts/capture.sh with more rounds")
        return 1

    Xa, ya = np.array(X, float), np.array(y)
    clf = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=0)
    # Small dataset: report cross-validated predictions (every flow predicted while
    # held out), which is more honest than one lucky split.
    k = min(5, n_attack, len(y) - n_attack)
    cv = StratifiedKFold(n_splits=k, shuffle=True, random_state=0)
    pred = cross_val_predict(clf, Xa, ya, cv=cv)

    print(f"\n{k}-fold cross-validated results (every flow predicted while held out):")
    print(classification_report(ya, pred, target_names=["benign", "attack"], digits=3, zero_division=0))
    cm = confusion_matrix(ya, pred)
    print("confusion matrix [row=true, col=pred]  benign/attack:")
    print(cm)

    clf.fit(Xa, ya)
    import joblib
    joblib.dump({"model": clf, "features": FEATURES}, OUT / "detector.joblib")
    imp = sorted(zip(FEATURES, clf.feature_importances_), key=lambda t: -t[1])
    print("\ntop features:")
    for name, w in imp[:8]:
        print(f"  {name:<18} {w:.3f}")

    report = {
        "generated_at": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "n_flows": len(y), "n_attack": int(n_attack), "n_benign": int(len(y) - n_attack),
        "cv_folds": k,
        "confusion_matrix": cm.tolist(),
        "classification_report": classification_report(
            ya, pred, target_names=["benign", "attack"], output_dict=True, zero_division=0),
        "feature_importance": {n: float(w) for n, w in imp},
        "flows": rows,
    }
    (OUT / "detector_report.json").write_text(json.dumps(report, indent=2))
    print(f"\nwrote {OUT / 'detector_report.json'}")
    return 0
