import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from detector import AnomalyDetector, DEFAULT_THRESHOLDS  # noqa: E402

SYN = 0x02
SYN_ACK = 0x12


def types(anomalies):
    return [a["type"] for a in anomalies]


class DetectorTests(unittest.TestCase):
    def setUp(self):
        self.d = AnomalyDetector()
        self.t0 = 1_000_000.0

    def test_normal_traffic_is_quiet(self):
        for i in range(30):
            out = self.d.inspect_packet("10.0.0.2", "8.8.8.8", self.t0 + i, dport=443, tcp_flags=SYN_ACK)
            self.assertEqual(out, [])

    def test_port_scan_detected_once(self):
        hits = []
        for port in range(1, 40):
            hits += self.d.inspect_packet("10.0.0.9", "10.0.0.1", self.t0 + port * 0.1, dport=port, tcp_flags=SYN_ACK)
        self.assertEqual(types(hits).count("PORT_SCAN"), 1)   # deduplicated, not one per packet

    def test_slow_scan_outside_window_not_flagged(self):
        hits = []
        for port in range(1, 40):   # one port every 10 s -> only ~6 ports per 60 s window
            hits += self.d.inspect_packet("10.0.0.9", "10.0.0.1", self.t0 + port * 10, dport=1000 + port, tcp_flags=SYN_ACK)
        self.assertNotIn("PORT_SCAN", types(hits))

    def test_suspicious_port(self):
        out = self.d.inspect_packet("10.0.0.5", "10.0.0.1", self.t0, dport=3389, tcp_flags=SYN_ACK)
        self.assertEqual(types(out), ["SUSPICIOUS_PORT"])

    def test_syn_flood(self):
        hits = []
        for i in range(150):
            hits += self.d.inspect_packet("10.0.0.7", "10.0.0.1", self.t0 + i * 0.01, dport=80, tcp_flags=SYN)
        self.assertIn("SYN_FLOOD", types(hits))

    def test_syn_ack_is_not_counted_as_flood(self):
        hits = []
        for i in range(300):
            hits += self.d.inspect_packet("10.0.0.7", "10.0.0.1", self.t0 + i * 0.01, dport=80, tcp_flags=SYN_ACK)
        self.assertNotIn("SYN_FLOOD", types(hits))

    def test_high_traffic_can_trigger(self):
        # regression test: the old deque(maxlen=1000) made this alert impossible
        d = AnomalyDetector({"packets_per_second": 10, "time_window": 10})
        hits = []
        for i in range(500):
            hits += d.inspect_packet("10.0.0.3", "10.0.0.4", self.t0 + i * 0.01)
        self.assertIn("HIGH_TRAFFIC", types(hits))

    def test_arp_spoofing(self):
        self.assertEqual(self.d.inspect_arp("192.168.1.1", "aa:aa:aa:aa:aa:aa", self.t0), [])
        self.assertEqual(self.d.inspect_arp("192.168.1.1", "aa:aa:aa:aa:aa:aa", self.t0 + 1), [])
        out = self.d.inspect_arp("192.168.1.1", "bb:bb:bb:bb:bb:bb", self.t0 + 2)
        self.assertEqual(types(out), ["ARP_SPOOFING"])

    def test_port_scan_view(self):
        for port in (22, 80, 443):
            self.d.inspect_packet("10.0.0.9", "10.0.0.1", self.t0, dport=port, tcp_flags=SYN_ACK)
        self.assertEqual(self.d.port_scan_view(min_ports=3), {"10.0.0.9": [22, 80, 443]})

    def test_thresholds_override(self):
        d = AnomalyDetector({"port_scan_threshold": 3})
        self.assertEqual(d.thresholds["port_scan_threshold"], 3)
        self.assertEqual(DEFAULT_THRESHOLDS["port_scan_threshold"], 20)


if __name__ == "__main__":
    unittest.main()
