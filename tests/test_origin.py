import tempfile
import unittest
from pathlib import Path
from scapy.layers.l2 import Ether, ARP
from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import IPv6
from scapy.utils import PcapWriter, PcapNgWriter
from detector.packet_analyzer import traffic
from detector.origin_analyzer import origins, scope
from database.db_manager import save, load


class OriginTests(unittest.TestCase):
    def test_capture_evidence_and_history(self):
        a='02:00:00:00:00:01'
        b='02:00:00:00:00:02'
        packets=[Ether(src=a,dst=b)/ARP(),
                 Ether(src=a,dst=b)/IP(src='10.0.0.1',dst='192.0.2.1',ttl=55)/UDP(sport=1200,dport=53),
                 Ether(src=a,dst=b)/IPv6(src='2001:db8::1',dst='2001:db8::2',hlim=42)/UDP(sport=1200,dport=53)]
        with tempfile.TemporaryDirectory() as folder:
            for filename, writer in [('x.pcap',PcapWriter),('x.pcapng',PcapNgWriter)]:
                path=Path(folder)/filename
                with writer(str(path)) as out:
                    for packet in packets:
                        out.write(packet)
                rows,bad=traffic(filename,path.read_bytes())
                self.assertEqual(bad,1)
                self.assertEqual(rows[0]['capture_packet'],2)
                self.assertEqual(rows[0]['src_mac'],a)
                self.assertEqual(rows[1]['ttl_hop_limit'],42)
                result=origins(rows,[{'src_ip':'10.0.0.1'}],{0})
                ipv4=next(s for s in result['sources'] if s['src_ip']=='10.0.0.1')
                self.assertEqual(ipv4['source_macs'],{a:1})
                self.assertEqual(ipv4['suspicious_packets'],1)
                self.assertEqual(ipv4['alerts'],1)
                db=Path(folder)/'history.sqlite'
                key=save('origin',{'origin':result},[],db)
                self.assertEqual(load(key,db)[0]['origin'],result)

    def test_raw_ip_no_mac(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'raw.pcap'
            with PcapWriter(str(path),linktype=101) as out:
                out.write(IP(src='192.0.2.1',dst='192.0.2.2')/UDP())
            rows,_=traffic('raw.pcap',path.read_bytes())
            self.assertIsNone(rows[0]['src_mac'])
            self.assertEqual(origins(rows,[],set())['sources'][0]['source_macs'],{})

    def test_scope_csv_and_sample_limit(self):
        for ip,expected in [('10.0.0.1','Private'),('198.51.100.1','Documentation'),
                            ('2001:db8::1','Documentation'),('127.0.0.1','Loopback'),
                            ('8.8.8.8','Public'),('100.64.0.1','Shared carrier NAT')]:
            self.assertEqual(scope(ip),expected)
        header=b'timestamp,src_ip,dst_ip,src_port,dst_port,protocol,flags,length,src_mac\n'
        line=b'2026-01-01,192.0.2.1,192.0.2.2,1234,53,UDP,,60,02:00:00:00:00:01\n'
        rows,bad=traffic('x.csv',header+line*1002)
        self.assertEqual(bad,0)
        result=origins(rows,[],{1001})
        self.assertEqual(result['sources'][0]['packets'],1002)
        self.assertEqual(result['sources'][0]['suspicious_packets'],1)
        self.assertEqual(len(result['packet_samples']),1000)
        self.assertEqual(result['packet_samples'][0]['csv_row'],2)
