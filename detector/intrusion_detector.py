from collections import Counter, defaultdict, deque
from .alert_manager import alert

DEFAULTS = {"Port scan": (20, 10), "SYN flood": (100, 5),
            "DoS-like traffic": (200, 1), "Brute force": (5, 60),
            "Suspicious IP": (2, 300)}
UNITS = ["distinct ports", "SYN without ACK", "packets", "failed logins", "primary alerts"]


class Window:
    def __init__(self):
        self.queue = deque()
        self.counts = Counter()
        self.covered = -1

    def add(self, now, index, key, threshold, seconds):
        while self.queue and self.queue[0][0] < now - seconds * 10**9:
            _, _, old = self.queue.popleft()
            self.counts[old] -= 1
            if not self.counts[old]:
                del self.counts[old]
        before = len(self.counts)
        self.queue.append((now, index, key))
        self.counts[key] += 1
        return before, len(self.counts)


def detect(packets, logs, settings=None):
    config = {**DEFAULTS, **(settings or {})}
    if any(type(n) != int or n < 1 for pair in config.values() for n in pair):
        raise ValueError("Use positive integer thresholds and windows.")
    windows = defaultdict(Window)
    alerts, flagged = [], set()
    events = sorted(enumerate(packets + logs), key=lambda item: item[1]["timestamp"])
    kinds = list(DEFAULTS)

    def observe(rule, index, row, key):
        kind = kinds[rule]
        threshold, seconds = config[kind]
        window = windows[row["src_ip"], kind]
        before, count = window.add(row["timestamp"].value, index, key, threshold, seconds)
        if count < threshold:
            return
        if rule < 3:
            # Mark each contributing packet once per rule, including pre-threshold rows.
            for _, number, _ in reversed(window.queue):
                if number == window.covered:
                    break
                flagged.add(number)
            window.covered = index
        if before >= threshold:
            return
        evidence = f"{count} {UNITS[rule]} in {seconds}s"
        if rule == 0:
            evidence += " (first ports " + ", ".join(map(str, list(window.counts)[:6])) + ")"
        if rule == 4:
            evidence += " (" + ", ".join(x[2][1] for x in list(window.queue)[-4:]) + ")"
        record = alert(row, kind, evidence, f">= {threshold} {UNITS[rule]} per source / {seconds}s")
        alerts.append(record)
        if rule != 4:
            observe(4, index, row, (record["id"], kind))

    for index, row in events:
        if index >= len(packets):
            if row["result"] == "Failed":
                observe(3, index, row, index)
            continue
        if row["dst_port"] is not None:
            observe(0, index, row, row["dst_port"])
        if row["protocol"] == "TCP" and "S" in row["flags"] and "A" not in row["flags"]:
            observe(1, index, row, index)
        observe(2, index, row, index)
    return alerts, flagged
