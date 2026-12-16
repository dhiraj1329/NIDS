"""Describe source headers and observed connections using offline evidence."""
from collections import Counter
from ipaddress import ip_address, ip_network

DOCUMENTATION = [ip_network(n) for n in ('192.0.2.0/24','198.51.100.0/24','203.0.113.0/24','2001:db8::/32')]
PRIVATE = [ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','fc00::/7')]


def scope(value):
    ip = ip_address(value)
    if ip.is_unspecified:
        return 'Unspecified'
    if ip.is_loopback:
        return 'Loopback'
    if ip.is_multicast:
        return 'Multicast'
    if ip.is_link_local:
        return 'Link-local'
    if any(ip in network for network in DOCUMENTATION):
        return 'Documentation'
    if any(ip in network for network in PRIVATE):
        return 'Private'
    if ip.version == 4 and ip in ip_network('100.64.0.0/10'):
        return 'Shared carrier NAT'
    return 'Public' if ip.is_global else 'Other special-use'


def origins(packets, alerts, flagged):
    groups = {}
    alert_counts = Counter(a['src_ip'] for a in alerts)
    samples = []
    for index, packet in enumerate(packets):
        src = packet['src_ip']
        timestamp = packet['timestamp'].isoformat()
        if src not in groups:
            groups[src] = dict(src_ip=src, scope=scope(src), packets=0, bytes=0, suspicious_packets=0,
                               alerts=alert_counts[src], first_seen=timestamp, last_seen=timestamp,
                               destinations=Counter(), protocols=Counter(), source_macs=Counter(),
                               destination_macs=Counter(), ports=Counter(), ttl_hop_limits=Counter())
        group = groups[src]
        group['packets'] += 1
        group['bytes'] += packet['length']
        group['suspicious_packets'] += int(index in flagged)
        group['first_seen'] = min(group['first_seen'], timestamp)
        group['last_seen'] = max(group['last_seen'], timestamp)
        group['destinations'][packet['dst_ip']] += 1
        group['protocols'][packet['protocol']] += 1
        for field, key in [('src_mac','source_macs'),('dst_mac','destination_macs'),('dst_port','ports'),('ttl_hop_limit','ttl_hop_limits')]:
            value = packet.get(field)
            if value is not None:
                group[key][str(value)] += 1
        if len(samples)<1000:
            samples.append({**packet, 'timestamp':timestamp, 'matched_rule_window':index in flagged})
    for group in groups.values():
        for key in ('destinations','protocols','source_macs','destination_macs','ports','ttl_hop_limits'):
            group[key] = dict(group[key].most_common())
    return dict(sources=sorted(groups.values(),key=lambda g:(-g['packets'],g['src_ip'])), packet_samples=samples)
