# NetShield synthetic SSH Log Analyzer dataset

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
