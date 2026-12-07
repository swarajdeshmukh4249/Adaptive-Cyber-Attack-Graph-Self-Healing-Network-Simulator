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


if __name__ == "__main__":
    unittest.main()
