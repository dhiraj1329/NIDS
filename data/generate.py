from datetime import datetime, timedelta
from pathlib import Path


def time(ms):
    return (datetime(2026, 11, 10, 9) + timedelta(milliseconds=ms)).isoformat() + "Z"


rows = ["timestamp,src_ip,dst_ip,src_port,dst_port,protocol,flags,length"]
for i in range(120):
    service = "443,TCP,PA" if i % 3 else "53,UDP,"
    rows.append(f"{time(i*1000)},192.0.2.{1+i%12},203.0.113.8,{52000+i},{service},{70+i*17%1200}")
for n, start, src, proto, step in [(23,18000,1,"TCP,A",300),(112,55000,2,"TCP,S",27),(226,92000,3,"UDP,",3)]:
    for i in range(n):
        rows.append(f"{time(start+i*step)},198.51.100.{src},203.0.113.12,{40000+i},{8000+i if src==1 else 443},{proto},{512 if src==3 else 60}")
logs = []
for i in range(12):
    status, ip = ("Failed","198.51.100.1") if i%3 else ("Accepted","192.0.2.2")
    logs.append(f"{time(i*5000)} gateway sshd[{1234+i}]: {status} password for analyst from {ip} port 50123 ssh2")
for name, lines in [("traffic.csv",rows), ("auth.log",logs)]:
    Path(__file__).with_name("sample_"+name).write_text("\n".join(lines)+"\n", encoding="utf8")

