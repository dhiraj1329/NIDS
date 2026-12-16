import unittest
import tempfile
from pathlib import Path
from detector.packet_analyzer import traffic, instant
from detector.log_analyzer import authentication
from detector.intrusion_detector import detect, DEFAULTS
from database.db_manager import save, load, history
from utils.report_generator import csv_report, pdf_report
import pandas as pd
from io import BytesIO

DATA = Path(__file__).resolve().parents[1]/"data"


class Tests(unittest.TestCase):
    def test_boundaries(self):
        start = instant("2026-01-01")
        for rule,(n,seconds) in list(DEFAULTS.items())[:4]:
            with self.subTest(rule=rule):
                rows = [dict(timestamp=start,src_ip="192.0.2.1",dst_port=i if rule=="Port scan" else 80,
                             protocol="TCP",flags="S" if rule=="SYN flood" else "A",result="Failed")
                        for i in range(n)]

                def matches():
                    args = ([], rows) if rule=="Brute force" else (rows, [])
                    return [a["attack_type"] for a in detect(*args)[0]]

                rows[-1]["timestamp"] += pd.Timedelta(seconds=seconds)
                rows[-1]["src_ip"] = "192.0.2.3"
                self.assertNotIn(rule,matches())
                rows[-1]["src_ip"] = "192.0.2.1"
                self.assertIn(rule,matches())
                rows[-1]["timestamp"] += pd.Timedelta(milliseconds=1)
                self.assertNotIn(rule,matches())
                rows[-1]["timestamp"] = start
                rows[-1].update(flags="SA",result="Accepted",dst_port=80 if rule!="Port scan" else 0)
                if rule!="DoS-like traffic":
                    self.assertNotIn(rule,matches())

    def test_correlation(self):
        logs,_ = authentication((DATA/"sample_auth.log").read_bytes())
        logs = [dict(logs[1]), dict(logs[1])]
        for gap, expected in [(300,True),(301,False),(1,False)]:
            logs[1]["timestamp"] = logs[0]["timestamp"] + pd.Timedelta(seconds=gap)
            alerts,_ = detect([],logs,{"Brute force":(1,2)})
            self.assertEqual(any(a["attack_type"]=="Suspicious IP" for a in alerts),expected)

    def test_demo(self):
        packets,bad = traffic("x.csv",(DATA/"sample_traffic.csv").read_bytes())
        logs,skip = authentication((DATA/"sample_auth.log").read_bytes())
        alerts,flagged = detect(packets, logs)
        self.assertEqual((bad,skip,len(packets),len(logs),len(flagged)),(0,0,481,12,361))
        self.assertCountEqual([a["attack_type"] for a in alerts],list(DEFAULTS))
        meta = {"metrics":{"Total packets":481}}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"test.sqlite"
            key = save("a'?",meta,alerts,path)
            self.assertEqual(history(path)[0][2],"a'?")
            self.assertEqual(load(key,path),(meta,alerts))
        df = pd.read_csv(BytesIO(csv_report(meta,alerts)))
        self.assertEqual(df.id.tolist(),[a["id"] for a in alerts])
        self.assertEqual(df.Critical.iloc[0],1)
        self.assertTrue(pdf_report(meta,alerts).startswith(b"%PDF"))

    def test_invalid(self):
        for name,raw in [("x.csv",b"x"),("x.pcap",b"x"),("x.pcapng",b"x"),("x.exe",b"x"),("x.csv",b""),("x.csv",bytes(104857601))]:
            with self.assertRaises(ValueError):
                traffic(name,raw)
        with self.assertRaises(ValueError):
            authentication(b"not a log")
        sample = (DATA/"sample_traffic.csv").read_bytes()
        self.assertEqual(traffic("x.csv",sample+b"bad,row\n")[1],1)

    def test_captures(self):
        from scapy.layers.l2 import Ether
        from scapy.layers.inet import IP,TCP
        from scapy.utils import PcapWriter,PcapNgWriter
        packet = Ether(src="02:00:00:00:00:01",dst="02:00:00:00:00:02")/IP(src="192.0.2.1",dst="192.0.2.2")/TCP(dport=443,flags="SA")
        with tempfile.TemporaryDirectory() as folder:
            for name,writer in [("a.pcap",PcapWriter),("a.pcapng",PcapNgWriter)]:
                path = Path(folder)/name
                with writer(str(path)) as out:
                    out.write(packet)
                rows,bad = traffic(name,path.read_bytes())
                self.assertEqual((bad,rows[0]["flags"],rows[0]["dst_port"]),(0,"SA",443))

    def test_dataset(self):
        from detector.dataset import profile
        raw = b"proto,dur,spkts,dpkts,attack_cat,label\nudp,1,2,3,Normal,0\n" + b"tcp,1,1,2,Generic,1\n"*50001
        info,preview = profile(raw)
        self.assertEqual(info["metrics"]["CSV rows"],50002)
        self.assertEqual(info["metrics"]["Flow packets"],150008)
        self.assertEqual(info["categories"]["Generic"],50001)
        self.assertEqual(len(preview),100)
        self.assertEqual(profile(b"name;number\nx;1\n")[0]["format"],"CSV overview")

    def test_packet_aliases(self):
        from detector.dataset import profile
        raw = b"Timestamp,Source IP,Destination IP,sport,dport,proto,TCP Flags,len,extra\n2026-01-01,192.0.2.1,192.0.2.2,100,443,6,SA,60,x\n"
        self.assertIsNone(profile(raw))
        self.assertEqual(traffic("test.csv",raw)[0][0]["protocol"],"TCP")

    def test_size_limit(self):
        from detector.packet_analyzer import validate
        validate(bytes(100*1024**2))
        with self.assertRaises(ValueError):
            validate(bytes(100*1024**2+1))

    def test_suspicious_preview_after_normal_chunk(self):
        from detector.dataset import profile
        raw = b"proto,dur,spkts,dpkts,attack_cat,label\n"
        raw += b"tcp,1,1,1,Normal,0\n"*10005
        raw += b"udp,1,2,3,DoS,1\n"*120
        meta,preview = profile(raw)
        self.assertEqual(len(meta["suspicious_preview"]),100)
        self.assertEqual(meta["metrics"]["Suspicious labeled flows"],120)
        self.assertEqual(meta["suspicious_preview"][0]["CSV row"],10007)
        self.assertTrue(all(r["attack_cat"]=="DoS" for r in meta["suspicious_preview"]))
        from database.db_manager import save,load
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"preview.sqlite"
            key = save("flow",meta,[],path)
            self.assertEqual(load(key,path)[0]["suspicious_preview"],meta["suspicious_preview"])
