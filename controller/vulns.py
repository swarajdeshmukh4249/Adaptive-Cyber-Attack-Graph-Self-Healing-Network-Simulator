"""Real vulnerability data: NVD (CVEs by CPE) and FIRST EPSS (exploitation probability).

Results are cached under lab/out/cache so the graph can be rebuilt offline and the
public APIs are not hammered (NVD allows ~5 requests per 30 s without a key).
"""
from __future__ import annotations

import json
import re
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

CACHE = Path(__file__).resolve().parent.parent / "lab" / "out" / "cache"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS = "https://api.first.org/data/v1/epss"
_UA = {"User-Agent": "cyberlab-controller/0.1"}


@dataclass
class Cve:
    id: str
    score: float
    vector: str           # CVSS vector string
    network: bool         # attack vector NETWORK
    code_exec_like: bool  # high confidentiality and integrity impact: our proxy for takeover
    summary: str
    epss: Optional[float] = None


_last_call = 0.0


def _get_json(url: str, timeout: float = 60) -> dict:
    global _last_call
    if url.startswith(NVD):  # stay under NVD's anonymous limit of 5 requests / 30 s
        wait = 6.5 - (time.time() - _last_call)
        if wait > 0:
            time.sleep(wait)
        _last_call = time.time()
    req = urllib.request.Request(url, headers=_UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def _cached(key: str, fetch, max_age_h: float = 24.0):
    CACHE.mkdir(parents=True, exist_ok=True)
    path = CACHE / (urllib.parse.quote(key, safe="") + ".json")
    if path.exists() and time.time() - path.stat().st_mtime < max_age_h * 3600:
        return json.loads(path.read_text())
    try:
        data = fetch()
    except Exception:
        if path.exists():  # offline: fall back to a stale copy
            return json.loads(path.read_text())
        raise
    path.write_text(json.dumps(data))
    return data


def _metric(cve: dict) -> tuple:
    m = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        if m.get(key):
            d = m[key][0]["cvssData"]
            return (float(d.get("baseScore", 0)), d.get("vectorString", ""),
                    d.get("attackVector", ""),
                    d.get("confidentialityImpact") or d.get("vulnConfidentialityImpact", ""),
                    d.get("integrityImpact") or d.get("vulnIntegrityImpact", ""))
    return (0.0, "", "", "", "")


def _vtuple(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v))


def _affects(cve: dict, cpe: str) -> bool:
    """True only if the CVE marks *our* product as vulnerable at *our* version.

    NVD's virtualMatchString also returns CVEs where the product only appears as
    the platform something else runs on (e.g. a Next.js bug "running on" Node.js,
    or an Apache bug "with" OpenSSL). Those carry vulnerable=false and are dropped.
    """
    _, _, _, vendor, product, version, update, *_ = cpe.split(":")
    ours = _vtuple(version + (update if update not in ("*", "-") else ""))
    for cfg in cve.get("configurations", []):
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                parts = m.get("criteria", "").split(":")
                if len(parts) < 7 or parts[3] != vendor or parts[4] != product:
                    continue
                if parts[5] not in ("*", "-"):  # an exact version
                    exact = parts[5] + (parts[6] if parts[6] not in ("*", "-") else "")
                    if _vtuple(exact) == ours or (_vtuple(parts[5]) == ours and parts[6] in ("*", "-")):
                        return True
                    continue
                lo_i, lo_x = m.get("versionStartIncluding"), m.get("versionStartExcluding")
                hi_i, hi_x = m.get("versionEndIncluding"), m.get("versionEndExcluding")
                if not any((lo_i, lo_x, hi_i, hi_x)):
                    continue  # "all versions": too vague to count
                if lo_i and ours < _vtuple(lo_i): continue
                if lo_x and ours <= _vtuple(lo_x): continue
                if hi_i and ours > _vtuple(hi_i): continue
                if hi_x and ours >= _vtuple(hi_x): continue
                return True
    return False


def cves_for(cpe: str) -> List[Cve]:
    # Query NVD with the update field wildcarded: its own matching misses ranges
    # when an update such as OpenSSH's "p1" is given. _affects() filters exactly.
    parts = cpe.split(":")
    query = ":".join(parts[:6] + ["*"] + parts[7:])

    def fetch():
        url = f"{NVD}?{urllib.parse.urlencode({'virtualMatchString': query, 'resultsPerPage': 2000})}"
        return _get_json(url)

    data = _cached("nvd:" + query, fetch)
    out = []
    for v in data.get("vulnerabilities", []):
        c = v["cve"]
        if not _affects(c, cpe):
            continue
        score, vector, av, conf, integ = _metric(c)
        desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
        out.append(Cve(
            id=c["id"], score=score, vector=vector, network=av == "NETWORK",
            code_exec_like=conf == "HIGH" and integ == "HIGH", summary=desc[:200],
        ))
    return out


def add_epss(cves: List[Cve]) -> None:
    ids = sorted({c.id for c in cves})
    scores: Dict[str, float] = {}
    for i in range(0, len(ids), 100):
        chunk = ids[i:i + 100]
        data = _cached("epss:" + ",".join(chunk),
                       lambda: _get_json(f"{EPSS}?cve={','.join(chunk)}"))
        for row in data.get("data", []):
            scores[row["cve"]] = float(row["epss"])
    for c in cves:
        c.epss = scores.get(c.id)
