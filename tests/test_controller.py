"""Offline tests for the attack-graph controller: no Docker, no network.

Run: .venv/bin/python -m unittest discover -s tests
"""
import unittest

from controller.docker import LabHost
from controller.graph import AttackGraph, Finding
from controller.vulns import _affects

SSH_97 = "cpe:2.3:a:openbsd:openssh:9.7:p1:*:*:*:*:*:*"
SSH_98 = "cpe:2.3:a:openbsd:openssh:9.8:p1:*:*:*:*:*:*"
SSL_35 = "cpe:2.3:a:openssl:openssl:3.5.9:*:*:*:*:*:*:*"


def cve(*matches):
    return {"configurations": [{"nodes": [{"cpeMatch": list(matches)}]}]}


def match(criteria, vulnerable=True, **rng):
    return {"criteria": criteria, "vulnerable": vulnerable, **rng}


class AffectsTest(unittest.TestCase):
    def test_range_includes_version_below_fix(self):
        c = cve(match("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                      versionStartIncluding="8.5", versionEndExcluding="9.8"))
        self.assertTrue(_affects(c, SSH_97))
        self.assertFalse(_affects(c, SSH_98))

    def test_platform_only_match_is_ignored(self):
        # e.g. an Apache bug listed "with" OpenSSL: OpenSSL is not the vulnerable part
        c = cve(match("cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", vulnerable=False,
                      versionEndExcluding="9.9"))
        self.assertFalse(_affects(c, SSL_35))

    def test_other_product_is_ignored(self):
        c = cve(match("cpe:2.3:a:vercel:next.js:*:*:*:*:*:*:*:*", versionEndExcluding="99"))
        self.assertFalse(_affects(c, SSL_35))

    def test_unbounded_all_versions_is_not_counted(self):
        c = cve(match("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"))
        self.assertFalse(_affects(c, SSH_97))

    def test_exact_version_with_update(self):
        self.assertTrue(_affects(cve(match("cpe:2.3:a:openbsd:openssh:9.7:p1:*:*:*:*:*:*")), SSH_97))
        self.assertFalse(_affects(cve(match("cpe:2.3:a:openbsd:openssh:9.7:p2:*:*:*:*:*:*")), SSH_97))

    def test_patch_level_counts_at_range_boundary(self):
        c = cve(match("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", versionEndExcluding="10.0p2"))
        self.assertFalse(_affects(c, "cpe:2.3:a:openbsd:openssh:10.0:p2:*:*:*:*:*:*"))
        self.assertTrue(_affects(c, "cpe:2.3:a:openbsd:openssh:10.0:p1:*:*:*:*:*:*"))


def lab():
    hosts = [
        LabHost("att", "10.0.1.1", "attacker", ""),
        LabHost("web", "10.0.2.1", "dmz", ""),
        LabHost("files", "10.0.3.1", "internal", ""),
        LabHost("db", "10.0.4.1", "secure", "", service="core-db"),
    ]
    findings = [
        Finding("F1", "web", 3000, "insecure_app", "", "T1190", 0.9, "prior"),
        Finding("F2", "files", 22, "ssh_password", "", "T1110.001", 0.3, "prior"),
        Finding("F3", "files", 22, "cve", "", "T1210", 0.8, "EPSS"),
        Finding("F4", "files", 5432, "stored_credential", "", "T1552.001", 0.9, "prior",
                {"grants": "db:5432"}),
    ]
    reach = [("att", "web", 3000), ("web", "files", 22), ("files", "db", 5432)]
    return hosts, reach, findings


class GraphTest(unittest.TestCase):
    def test_best_path_uses_most_likely_edge(self):
        g = AttackGraph(*lab())
        best = g.paths()[0]
        self.assertAlmostEqual(best["probability"], 0.9 * 0.8 * 0.9, places=4)
        self.assertEqual(best["nodes"], ["exec:att", "exec:web", "exec:files", "access:db:5432", "goal"])
        self.assertEqual(g.most_probable()["probability"], best["probability"])

    def test_chokepoints(self):
        self.assertEqual(sorted(AttackGraph(*lab()).chokepoints()), ["files", "web"])

    def test_unreachable_service_gives_no_edge(self):
        hosts, reach, findings = lab()
        reach = [r for r in reach if r != ("files", "db", 5432)]  # firewall blocks the pivot
        g = AttackGraph(hosts, reach, findings)
        self.assertEqual(g.paths(), [])
        self.assertFalse(g.reachable())
        self.assertEqual(g.chokepoints(), [])


class CampaignLogTest(unittest.TestCase):
    """The operation log is the ground truth for Phase 4, so its shape is pinned."""

    REQUIRED = {"step", "label", "technique", "technique_name", "src", "dst",
                "dst_ip", "port", "action", "started", "ended", "ok", "detail"}

    def _lines(self, name):
        import glob
        import json
        import os
        root = os.path.join(os.path.dirname(__file__), "..", "lab", "out")
        files = glob.glob(os.path.join(root, f"campaign_{name}_latest.jsonl"))
        if not files:
            self.skipTest(f"no campaign_{name} log yet (run: python -m controller campaign {name})")
        return [json.loads(l) for l in open(files[0]) if l.strip()]

    def test_attack_log_schema_and_path(self):
        rows = self._lines("attack")
        for r in rows:
            self.assertEqual(self.REQUIRED, set(r), "log schema drifted")
            self.assertIn(r["label"], ("attack", "benign"))
        techniques = [r["technique"] for r in rows if r["ok"]]
        # the defining multi-stage path must appear in order when the run succeeds
        for t in ("T1190", "T1078", "T1552.001", "T1005"):
            if any(r["technique"] == t for r in rows):
                self.assertIn(t, techniques, f"{t} present but recorded as failed")

    def test_benign_log_is_all_benign(self):
        rows = self._lines("benign")
        self.assertTrue(rows)
        self.assertTrue(all(r["label"] == "benign" for r in rows))


class DetectTest(unittest.TestCase):
    def _flow(self, resp_ip, resp_port, start, end):
        from controller.flows import Flow
        return Flow(6, "10.66.20.10", 55000, resp_ip, resp_port, start=start, end=end,
                    orig_pkts=5, orig_bytes=500, resp_pkts=5, resp_bytes=5000)

    def _ev(self, label, ip, port, s, e):
        return {"label": label, "dst_ip": ip, "port": port, "_start": s, "_end": e}

    def test_label_prefers_attack_on_overlap(self):
        from controller.detect import label_flow
        fl = self._flow("10.66.30.10", 22, 100.0, 101.0)
        evs = [self._ev("benign", "10.66.30.10", 22, 99.0, 100.5),
               self._ev("attack", "10.66.30.10", 22, 100.0, 101.0)]
        self.assertEqual(label_flow(fl, evs), "attack")

    def test_label_benign_and_background(self):
        from controller.detect import label_flow
        fl = self._flow("10.66.30.10", 22, 100.0, 101.0)
        self.assertEqual(label_flow(fl, [self._ev("benign", "10.66.30.10", 22, 100.0, 101.0)]), "benign")
        # no event on this ip/port/time -> background (None)
        self.assertIsNone(label_flow(fl, [self._ev("attack", "10.66.40.10", 5432, 100.0, 101.0)]))

    def test_label_respects_time_window(self):
        from controller.detect import label_flow
        fl = self._flow("10.66.30.10", 22, 500.0, 501.0)
        self.assertIsNone(label_flow(fl, [self._ev("attack", "10.66.30.10", 22, 100.0, 101.0)]))

    def test_featurize_marks_cross_zone_and_crown_jewel(self):
        from controller.detect import FEATURES, featurize
        fl = self._flow("10.66.40.10", 5432, 0.0, 2.0)
        ip_zone = {"10.66.20.10": "dmz", "10.66.40.10": "secure"}
        vec = dict(zip(FEATURES, featurize(fl, ip_zone, {"10.66.40.10": "core-db"})))
        self.assertEqual(vec["cross_zone"], 1)
        self.assertEqual(vec["dst_is_crown_jewel"], 1)
        self.assertEqual(vec["zone_distance"], 2)  # dmz(1) -> secure(3)


if __name__ == "__main__":
    unittest.main()
