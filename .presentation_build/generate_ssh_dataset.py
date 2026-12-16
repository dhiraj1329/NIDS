"""Create and verify a synthetic SSH dataset using NetShield's real parser."""
from pathlib import Path
from datetime import datetime, timedelta, timezone
import sys, csv, json
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from detector.log_analyzer import authentication
from detector.intrusion_detector import detect, DEFAULTS

OUT = ROOT / 'data' / 'ssh_demo'
OUT.mkdir(parents=True, exist_ok=True)
start = datetime(2026, 12, 15, 9, tzinfo=timezone.utc)
records = []

def add(scenario, ip, offsets, result='Failed', method='password', user='analyst'):
    for offset in offsets:
        time = start + timedelta(seconds=offset)
        timestamp = time.isoformat(timespec='milliseconds').replace('+00:00', 'Z')
        pid = 2000 + len(records)
        invalid = 'invalid user ' if user == 'testadmin' else ''
        line = f'{timestamp} gateway sshd[{pid}]: {result} {method} for {invalid}{user} from {ip} port {50000+len(records)} ssh2'
        records.append(dict(time=time, scenario=scenario, src_ip=ip, result=result, method=method, line=line))

for i in range(80):
    add('Successful authentication', f'192.0.2.{10+i%8}', [i*10], 'Accepted', 'publickey' if i%2 else 'password')
add('Below threshold', '192.0.2.30', [0,10,20,30])
add('Sustained brute-force pattern', '198.51.100.10', range(0,60,5), user='testadmin')
add('Slow failures', '198.51.100.20', range(0,240,30))
add('Inclusive 60-second boundary', '198.51.100.30', [0,15,30,45,60])
add('Outside 60-second boundary', '198.51.100.40', [0,15,30,45,60.001])
add('Repeated bursts and correlation', '203.0.113.10', [0,5,10,15,20,90,95,100,105,110])
add('IPv6 public-key failures', '2001:db8::50', [200,205,210,215,220], method='publickey')
records.sort(key=lambda r:r['time'])
content='\n'.join(r['line'] for r in records)+'\n'
(OUT/'NetShield_SSH_Demo.log').write_text(content, encoding='utf8')
parsed, skipped=authentication(content.encode())
alerts, flagged=detect([],parsed)
expected=Counter({('198.51.100.10','Brute force'):1, ('198.51.100.30','Brute force'):1,
                  ('203.0.113.10','Brute force'):2, ('203.0.113.10','Suspicious IP'):1,
                  ('2001:db8::50','Brute force'):1})
assert Counter((a['src_ip'],a['attack_type']) for a in alerts)==expected
assert len(parsed)==129 and skipped==0 and not flagged
assert Counter(r['result'] for r in parsed)=={'Accepted':80,'Failed':49}

with (OUT/'SSH_Demo_Ground_Truth.csv').open('w',newline='',encoding='utf8') as f:
    writer=csv.DictWriter(f,fieldnames=['log_line','timestamp','scenario','src_ip','result','method'])
    writer.writeheader()
    for i,r in enumerate(records,1):
        writer.writerow(dict(log_line=i,timestamp=r['time'].isoformat(),scenario=r['scenario'],src_ip=r['src_ip'],result=r['result'],method=r['method']))

with (OUT/'SSH_Demo_Expected_Alerts.csv').open('w',newline='',encoding='utf8') as f:
    writer=csv.DictWriter(f,fieldnames=['timestamp','src_ip','attack_type','severity','evidence'])
    writer.writeheader()
    writer.writerows({k:a[k] for k in writer.fieldnames} for a in alerts)

guide='''# NetShield synthetic SSH Log Analyzer dataset

All records are synthetic. Addresses use documentation ranges. No network activity or attack execution is involved.

## Upload

1. Start NetShield and select **Log Analyzer**.
2. Under Detection settings, use **Brute force: 5 failed logins / 60 seconds** and **Suspicious IP: 2 primary alerts / 300 seconds**.
3. Upload **NetShield_SSH_Demo.log** to the SSH authentication log input.
4. Click **Analyze & save**.
5. Open **Intrusion Alerts** to inspect the six alerts. Open **Scan History** to reopen the scan, then **Reports** for PDF / CSV export.

The CSV files alongside the log are verification aids. Upload the `.log` file to Log Analyzer. CSV ground-truth labels do not affect the detector.

## Verified totals

- 129 accepted authentication records, 0 skipped lines.
- 80 Accepted logins and 49 Failed logins.
- 5 Brute force alerts and 1 Suspicious IP correlation alert.
- All 6 alerts have High severity. No Critical alerts.
- No packet traffic is included. Packet counts remain zero; SSH log lines are authentication events.

## Scenarios at the default settings

| Scenario | Source | Records | Expected alerts |
|---|---|---:|---|
| Successful password/public-key logins | 192.0.2.10–17 | 80 | None |
| Four failures in 30 seconds | 192.0.2.30 | 4 | None |
| Twelve failures in 55 seconds | 198.51.100.10 | 12 | 1 Brute force |
| Eight failures spaced 30 seconds apart | 198.51.100.20 | 8 | None |
| Five failures spanning exactly 60 seconds | 198.51.100.30 | 5 | 1 Brute force |
| Five failures spanning 60.001 seconds | 198.51.100.40 | 5 | None |
| Two separated bursts from the same source | 203.0.113.10 | 10 | 2 Brute force + 1 Suspicious IP |
| Five IPv6 public-key failures | 2001:db8::50 | 5 | 1 Brute force |

All event timestamps are UTC, starting at 2026-12-15 09:00:00Z. They represent synthetic event time, not capture or upload time.

## Explain during the demonstration

“NetShield parses source IP, timestamp and authentication result. It counts failed attempts separately for each source in an inclusive sliding window. Five failures within 60 seconds cause an alert. Accepted logins do not increment that count. Twelve sustained failures produce one threshold-crossing alert, rather than one alert for every failure. After the active count falls below five, a new burst can produce another alert. Two primary alerts within 300 seconds generate the correlation alert.”

The exact-60-second case is included because the window includes both endpoints. The 60.001-second case has only four active failures at the final event, so it does not alert.

No alert means only that the configured threshold did not match. Slow guessing can evade this rule. A brute-force alert does not prove successful compromise.

## Verification files

- `SSH_Demo_Ground_Truth.csv`: scenario and authentication result for every log line.
- `SSH_Demo_Expected_Alerts.csv`: actual timestamps, sources, severity and evidence returned by NetShield at the defaults.

The dataset was parsed and evaluated with the project's current `authentication()` and `detect()` functions. Assertions verified all totals and the expected per-source alert counts. Alert UUIDs are intentionally excluded because each execution generates new IDs.
'''
(OUT/'README.md').write_text(guide,encoding='utf8')
print(json.dumps(dict(log=str(OUT/'NetShield_SSH_Demo.log'),records=len(parsed),results=dict(Counter(r['result'] for r in parsed)),skipped=skipped,alerts=[{k:a[k] for k in ('timestamp','src_ip','attack_type')} for a in alerts]),indent=2))
