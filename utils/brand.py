"""Identity shared by the application and standalone report generators."""
from pathlib import Path

NAME = "NetShield"
TITLE = "NetShield – Network Intrusion Detection and Threat Monitoring System"
TAGLINE = "Detect. Analyze. Defend."
DASHBOARD = "NetShield Security Operations Center"
SUBTITLE = "Intelligent Network Intrusion Detection and Threat Monitoring."
LOGO = Path(__file__).resolve().parents[1] / "assets" / "netshield.png"


def report_csv(frame, kind):
    """Keep the original data columns and one machine-readable header row."""
    output = frame.copy(deep=False)
    heading = "NetShield report"
    while heading in output:
        heading += " type"
    output.insert(0, heading, kind)
    return output.to_csv(index=False).encode("utf-8-sig")
