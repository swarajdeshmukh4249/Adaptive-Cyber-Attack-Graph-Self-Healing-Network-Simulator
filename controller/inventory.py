"""Credentialed inventory: exact component versions and exposed credentials.

A network scan alone reports PostgreSQL as "9.6.0 or later", which is useless for
CVE matching. Real scanners solve this with a credentialed scan or an agent; here
the agent is `docker exec`.
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional

from . import docker


@dataclass
class Component:
    name: str
    version: str
    cpe: str
    port: int  # the network service through which the component is exposed


@dataclass
class Credential:
    host: str        # where the credential was found
    path: str
    kind: str        # pgpass | ssh-key | env-file
    grants_ip: str   # what it opens (empty if unknown)
    grants_port: int
    user: str        # never the secret itself


# (component, probe command, regex for the version, CPE template, exposing port)
_PROBES = [
    ("openssh", ["sh", "-c", "sshd -V 2>&1 | head -1"], r"OpenSSH_([\d.]+)(p\d+)?",
     "cpe:2.3:a:openbsd:openssh:{v}:{u}:*:*:*:*:*:*", 22),
    ("openssl", ["sh", "-c", "sshd -V 2>&1 | head -1"], r"OpenSSL ([\d.]+)",
     "cpe:2.3:a:openssl:openssl:{v}:*:*:*:*:*:*:*", 22),
    ("postgresql", ["postgres", "--version"], r"\) ([\d.]+)",
     "cpe:2.3:a:postgresql:postgresql:{v}:*:*:*:*:*:*:*", 5432),
    ("node.js", ["/nodejs/bin/node", "--version"], r"v([\d.]+)",
     "cpe:2.3:a:nodejs:node.js:{v}:*:*:*:*:*:*:*", 3000),
    ("juice_shop", ["/nodejs/bin/node", "-e",
                    "console.log(require('/juice-shop/package.json').version)"], r"^([\d.]+)",
     "cpe:2.3:a:owasp:juice_shop:{v}:*:*:*:*:*:*:*", 3000),
]


def _probe(host: str, probe) -> Optional[Component]:
    name, cmd, rx, cpe_t, port = probe
    out = docker.exec_in(host, cmd, timeout=20)
    if not out:
        return None
    m = re.search(rx, out.strip(), re.M)
    if not m:
        return None
    version = m.group(1)
    update = (m.group(2) if m.lastindex and m.lastindex >= 2 else None) or "*"
    shown = version + (update if update != "*" else "")
    return Component(name, shown, cpe_t.format(v=version, u=update), port)


def components(hosts: List[docker.LabHost]) -> Dict[str, List[Component]]:
    jobs = [(h.name, p) for h in hosts for p in _PROBES]
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda j: (j[0], _probe(*j)), jobs))
    found: Dict[str, List[Component]] = {h.name: [] for h in hosts}
    for host, comp in results:
        if comp:
            found[host].append(comp)
    return found


# Only existing roots are searched: find exits non-zero on a missing root, and a
# non-zero exit would otherwise hide the files it did find.
_CRED_FIND = ("for d in /home /root /srv /var/www /opt; do [ -d $d ] && "
              "find $d -maxdepth 3 -type f \\( -name .pgpass -o -name id_rsa "
              "-o -name id_ed25519 -o -name .env \\) 2>/dev/null; done; true")


def credentials(hosts: List[docker.LabHost]) -> List[Credential]:
    """Credential-exposure audit: secrets left in files on each host."""
    creds: List[Credential] = []
    for h in hosts:
        listing = docker.exec_in(h.name, ["sh", "-c", _CRED_FIND])
        for path in (listing or "").split():
            if path.endswith(".pgpass"):
                body = docker.exec_in(h.name, ["cat", path]) or ""
                for line in body.splitlines():
                    parts = line.split(":")
                    if len(parts) >= 5 and not line.startswith("#"):
                        creds.append(Credential(h.name, path, "pgpass", parts[0],
                                                int(parts[1]) if parts[1].isdigit() else 5432, parts[3]))
            elif "id_" in path:
                creds.append(Credential(h.name, path, "ssh-key", "", 22, ""))
            else:
                creds.append(Credential(h.name, path, "env-file", "", 0, ""))
    return creds


def as_dict(obj) -> dict:
    return asdict(obj)
