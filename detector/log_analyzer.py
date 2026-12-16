import re
from .packet_analyzer import validate, address, instant, LIMIT

SSH = re.compile(r"^(\S+) \S+ sshd(?:\[\d+\])?: (Failed|Accepted) (?:password|publickey) for (?:invalid user )?\S+ from (\S+)(?:\s|$)")


def authentication(raw):
    validate(raw)
    rows, skipped = [], 0
    for i, line in enumerate(raw.decode("utf-8-sig").splitlines()):
        if i >= LIMIT:
            raise ValueError("Log exceeds 2,000,000 lines.")
        match = SSH.match(line)
        if match:
            t, result, src = match.groups()
            try:
                rows.append(dict(timestamp=instant(t), src_ip=address(src), result=result))
                continue
            except (ValueError, OverflowError):
                pass
        skipped += 1
    if not rows:
        raise ValueError("No supported SSH authentication records.")
    return rows, skipped
