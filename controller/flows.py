"""Turn a pcap captured at the router into bidirectional flow records.

Pure standard library: parses the pcap and the link / IP / TCP / UDP headers by
hand, so there is no dependency on scapy or libpcap. Byte counts use each packet's
original length, so a small capture snaplen does not distort them.

Link types handled: EN10MB (1), LINUX_SLL (113), LINUX_SLL2 (276) — the last two
are what `tcpdump -i any` produces.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

ETH, SLL, SLL2 = 1, 113, 276


@dataclass
class Flow:
    proto: int
    orig_ip: str
    orig_port: int
    resp_ip: str
    resp_port: int
    start: float = 0.0
    end: float = 0.0
    orig_pkts: int = 0
    orig_bytes: int = 0
    resp_pkts: int = 0
    resp_bytes: int = 0
    syns: int = 0
    fins: int = 0
    rsts: int = 0

    @property
    def duration(self) -> float:
        return max(0.0, self.end - self.start)


def _ip_payload(data: bytes, linktype: int) -> Optional[Tuple[int, str, str, int, int, int]]:
    off = {ETH: 14, SLL: 16, SLL2: 20}.get(linktype)
    if off is None or len(data) < off + 20:
        return None
    etype_pos = {ETH: 12, SLL: 14, SLL2: 0}[linktype]
    etype = struct.unpack_from(">H", data, etype_pos)[0]
    if etype != 0x0800:  # IPv4 only
        return None
    ihl = (data[off] & 0x0F) * 4
    proto = data[off + 9]
    src = ".".join(str(b) for b in data[off + 12:off + 16])
    dst = ".".join(str(b) for b in data[off + 16:off + 20])
    l4 = off + ihl
    if proto not in (6, 17) or len(data) < l4 + 4:
        return None
    sport, dport = struct.unpack_from(">HH", data, l4)
    flags = data[l4 + 13] if proto == 6 and len(data) > l4 + 13 else 0
    return proto, src, dst, sport, dport, flags


def parse_pcap(path: str) -> list:
    with open(path, "rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24:
            return []
        magic = hdr[:4]
        if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian, nano = ">", magic == b"\xa1\xb2\x3c\x4d"
        elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian, nano = "<", magic == b"\x4d\x3c\xb2\xa1"
        else:
            raise ValueError("not a pcap file")
        linktype = struct.unpack(endian + "IHHiIII", hdr)[6]

        flows: Dict[Tuple, Flow] = {}
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            ts_sec, ts_frac, incl, orig = struct.unpack(endian + "IIII", rh)
            data = f.read(incl)
            if len(data) < incl:
                break
            ts = ts_sec + ts_frac / (1e9 if nano else 1e6)
            parsed = _ip_payload(data, linktype)
            if not parsed:
                continue
            proto, src, dst, sport, dport, flags = parsed
            # canonical key so both directions map to one flow
            a, b = (src, sport), (dst, dport)
            key = (proto, *sorted([a, b]))
            fl = flows.get(key)
            if fl is None:
                fl = Flow(proto, src, sport, dst, dport, start=ts, end=ts)
                flows[key] = fl
            fl.end = max(fl.end, ts)
            fl.start = min(fl.start, ts)
            forward = (src, sport) == (fl.orig_ip, fl.orig_port)
            if forward:
                fl.orig_pkts += 1
                fl.orig_bytes += orig
            else:
                fl.resp_pkts += 1
                fl.resp_bytes += orig
            if proto == 6:
                if flags & 0x02:
                    fl.syns += 1
                if flags & 0x01:
                    fl.fins += 1
                if flags & 0x04:
                    fl.rsts += 1
        return list(flows.values())
