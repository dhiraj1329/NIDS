import csv
import io
import re
from ipaddress import ip_address
from pathlib import Path

import pandas as pd

LIMIT = 2_000_000
FIELDS = "timestamp src_ip dst_ip src_port dst_port protocol flags length".split()


def validate(raw):
    if not 0 < len(raw) <= 100 * 1024**2:
        raise ValueError("Provide a nonempty file up to 100 MiB.")


def address(value):
    if "%" in value:
        raise ValueError
    return str(ip_address(value))


def instant(value):
    t = pd.Timestamp(value)
    if pd.isna(t) or not 1970 <= t.year <= 2200:
        raise ValueError
    return t.tz_convert("UTC") if t.tzinfo else t.tz_localize("UTC")


def csv_info(raw):
    validate(raw)
    encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    first = io.TextIOWrapper(io.BytesIO(raw), encoding=encoding).readline(65537)
    if not first.strip() or len(first)>65536 or "\x00" in first:
        raise ValueError("Expected a text CSV with a header.")
    sep = max([",",";","\t","|"],key=first.count)
    header = next(csv.reader([first], delimiter=sep, strict=True))
    if len(header)>1024:
        raise ValueError("Maximum 1,024 CSV columns.")
    aliases = dict(time="timestamp", sourceip="src_ip", destinationip="dst_ip", sport="src_port",
                   sourceport="src_port", dport="dst_port", destinationport="dst_port",
                   proto="protocol", tcpflags="flags", packetlength="length", len="length")
    aliases.update({k.replace("_",""):k for k in FIELDS})
    keys = [re.sub("[^a-z0-9]", "", k.lower()) for k in header]
    return encoding, sep, [aliases.get(k,k) for k in keys]


def csv_rows(raw):
    encoding,sep,header = csv_info(raw)
    indices = [header.index(k) for k in FIELDS]
    reader = csv.reader(io.TextIOWrapper(io.BytesIO(raw), encoding=encoding), delimiter=sep, strict=True)
    next(reader)
    for number, row in enumerate(reader, start=2):
        if len(row)!=len(header):
            yield None
            continue
        t,src,dst,sp,dp,proto,flags,size = (row[i].strip() for i in indices)
        proto = {"6":"TCP","17":"UDP","1":"ICMP","58":"ICMPV6"}.get(proto,proto)
        try:
            proto = proto.upper()
            flags = flags.upper()
            if proto not in ("TCP", "UDP", "ICMP", "ICMPV6", "OTHER"):
                raise ValueError
            if not re.fullmatch("[FSRPAUECN]*", flags) or (proto != "TCP" and flags):
                raise ValueError
            if proto in ("TCP", "UDP"):
                sp, dp = int(sp), int(dp)
                if not (0 <= sp <= 65535 and 0 <= dp <= 65535):
                    raise ValueError
            elif sp or dp:
                raise ValueError
            if not 1 <= int(size) <= 1048576:
                raise ValueError
            metadata = {"csv_row": number}
            for key in ("srcmac", "dstmac"):
                if key in header:
                    mac = row[header.index(key)].strip().lower()
                    if mac and not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac):
                        raise ValueError
                    metadata[key.replace("mac", "_mac")] = mac or None
            yield instant(t), address(src), address(dst), sp if sp != "" else None, dp if dp != "" else None, proto, flags, int(size), metadata
        except (ValueError, TypeError, OverflowError):
            yield None


def capture_rows(raw, suffix):
    magic = raw[:4]
    if magic.hex() not in ("0a0d0d0a", "d4c3b2a1", "a1b2c3d4", "4d3cb2a1", "a1b23c4d"):
        raise ValueError("Unknown capture header.")
    from scapy.utils import RawPcapReader
    from scapy.layers.l2 import Ether, CookedLinux, CookedLinuxV2, Loopback
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    try:
        with RawPcapReader(io.BytesIO(raw)) as reader:
            for number, (buf, meta) in enumerate(reader, start=1):
                try:
                    link = getattr(meta, "linktype", getattr(reader, "linktype", None))
                    if link in (1,113,276,0):
                        packet = {1:Ether,113:CookedLinux,276:CookedLinuxV2,0:Loopback}[link](buf)
                        ip = packet.getlayer(IP) or packet.getlayer(IPv6)
                    elif link in (101, 228, 229):
                        ip = (IPv6 if buf[0] >> 4 == 6 else IP)(buf)
                    else:
                        ip = None
                    if ip is None or len(buf) < 20 or (ip.version == 6 and len(buf) < 40):
                        raise ValueError
                    if hasattr(meta, "sec"):
                        ts = meta.sec + meta.usec / (1e9 if reader.nano else 1e6)
                    else:
                        ts = ((meta.tshigh << 32) + meta.tslow) / meta.tsresol
                    layer = ip.payload
                    sp = dp = None
                    flags = ""
                    if isinstance(layer, (TCP, UDP)):
                        proto = layer.name.upper()
                        sp, dp = layer.sport, layer.dport
                        if isinstance(layer, TCP):
                            flags = str(layer.flags)
                    else:
                        proto = {1:"ICMP", 58:"ICMPV6"}.get(ip.proto if ip.version == 4 else ip.nh, "OTHER")
                    metadata = {"capture_packet": number, "ip_version": int(ip.version),
                                "ttl_hop_limit": int(ip.ttl if ip.version == 4 else ip.hlim),
                                "src_mac": str(packet.src) if link == 1 else None,
                                "dst_mac": str(packet.dst) if link == 1 else None}
                    yield instant(pd.Timestamp(ts, unit="s", tz="UTC")), address(ip.src), address(ip.dst), sp, dp, proto, flags, meta.wirelen, metadata
                except Exception:
                    yield None
    except Exception as exc:
        raise ValueError("Unreadable or damaged capture.") from exc


def traffic(name, raw):
    validate(raw)
    suffix = Path(name).suffix.lower()
    if suffix not in (".csv", ".pcap", ".pcapng"):
        raise ValueError("Unsupported traffic format.")
    rows = csv_rows(raw) if suffix == ".csv" else capture_rows(raw, suffix)
    accepted, skipped = [], 0
    for row in rows:
        if len(accepted) + skipped >= LIMIT:
            raise ValueError("File exceeds 2,000,000 records.")
        if row is None:
            skipped += 1
        else:
            record = dict(zip(FIELDS, row))
            if len(row) > len(FIELDS):
                record.update(row[-1])
            accepted.append(record)
    if not accepted:
        raise ValueError("No supported packets found.")
    return accepted, skipped
