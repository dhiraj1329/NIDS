from uuid import uuid4

GUIDANCE = {
    "Port scan": ("Medium", "Check asset inventory and approved discovery schedules."),
    "SYN flood": ("High", "Review handshake completion and service health."),
    "DoS-like traffic": ("Critical", "Compare baseline throughput and verify service impact."),
    "Brute force": ("High", "Review account activity, successful logins and MFA coverage."),
    "Suspicious IP": ("High", "Correlate host logs and check for shared NAT addresses."),
}


def alert(row, kind, evidence, rule):
    severity, advice = GUIDANCE[kind]
    return dict(id=uuid4().hex, timestamp=row["timestamp"].isoformat(),
                src_ip=row["src_ip"], attack_type=kind, severity=severity,
                confidence="Heuristic", evidence=evidence, rule=rule,
                recommendation=advice)
