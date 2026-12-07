"""Kiểm thử playbook trên dữ liệu tự tạo (không cần dữ liệu thật).  python -m unittest test_playbook"""
import sys
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import playbook as P  # noqa: E402
from cert_timeline import CertTimelines  # noqa: E402
from lanl_chain import LanlChains  # noqa: E402


def edges(rows):
    e = pd.DataFrame(rows, columns=["user", "src", "dst", "day"])
    e["new_src"] = e["day"] == e.groupby(["user", "src"])["day"].transform("min")
    e["new_dst"] = e["day"] == e.groupby(["user", "dst"])["day"].transform("min")
    return e


INC = {"incident_id": "i1", "visible_at": "2026-10-11T00:00:00Z", "day": 10, "event": {"dataset": "lanl"},
       "entity": {"type": "host", "id": "C1"}, "contributors": {"rules": []}}


class TestD3fend(unittest.TestCase):
    def test_catalogue_in_official_map(self):
        for kind, (attack, d3, _, _) in P.ACTIONS.items():
            self.assertIn(d3, {d["id"] for d in P.D3FEND[attack]}, kind)

    def test_check_rejects_wrong_code(self):
        a = P.action(INC, "block_host", "C1", "x")
        P.check_actions([a])
        with self.assertRaises(ValueError):
            P.check_actions([{**a, "d3fend": "D3-IOPR"}])  # chặn USB không thuộc ánh xạ của T1021

    def test_action_proposed_only(self):
        a = P.action(INC, "block_host", "C1", "x")
        self.assertEqual(a["status"], "proposed")
        self.assertTrue(a["impact"])
        self.assertEqual(a, P.action(INC, "block_host", "C1", "x"))  # id ổn định


class TestLanlChain(unittest.TestCase):
    def setUp(self):
        rows = [("U1", "C9", "C8", d) for d in range(2, 8)]  # hoạt động thường ở train
        rows += [("U1", "C1", "C2", 10), ("U2", "C1", "C3", 10), ("U2", "C3", "C4", 10),  # chuỗi: C1 -> C2, C3 -> C4
                 ("U3", "C1", "C5", 3), ("U3", "C1", "C5", 10)]                              # U3 đã dùng C1 từ trước
        self.ch = LanlChains(edges(rows), train=(2, 7))

    def test_host_chain(self):
        c = self.ch.for_host("C1", 10)
        self.assertEqual(c.accounts, ["U1", "U2"])
        self.assertEqual(c.hop1, ["C2", "C3"])
        self.assertEqual(c.hop2, ["C4"])
        self.assertGreater(c.confidence, 0.9)

    def test_user_chain_and_no_pivot(self):
        self.assertEqual(self.ch.for_user("U2", 10).pivot, "C1")
        c = self.ch.for_user("U3", 10)
        self.assertIsNone(c.pivot)
        self.assertEqual(c.confidence, 0.0)

    def test_only_past_data(self):
        c = self.ch.for_host("C1", 3)
        self.assertEqual(c.accounts, ["U3"])  # ngày 3 không thấy gì của ngày 10


class TestCertTimeline(unittest.TestCase):
    def test_new_steps_and_phases(self):
        s = pd.DataFrame([("AAA0001", 100, "Cài đặt", "usb", "usb", 1),
                          ("AAA0001", 125, "Cài đặt", "usb", "usb", 1),
                          ("AAA0001", 127, "Truy cập", "logon_offhours", "logon", 1),
                          ("AAA0001", 128, "Đưa dữ liệu ra", "file_copy", "usb", 3),
                          ("AAA0001", 140, "Chuẩn bị", "domain:x.com", "web", 1)],
                         columns=["user", "day", "phase", "key", "channel", "n"])
        t = CertTimelines(s).for_user("AAA0001", 128)
        self.assertEqual([x["key"] for x in t.steps], ["usb", "logon_offhours", "file_copy"])
        self.assertEqual([x["new"] for x in t.steps], [False, True, True])  # usb đã có ở ngày 100 (trong 30 ngày)
        self.assertEqual(t.new_phases, ["Truy cập", "Đưa dữ liệu ra"])
        self.assertEqual(t.confidence, 2)
        self.assertNotIn("domain:x.com", [x["key"] for x in t.steps])  # bước sau ngày incident không được dùng


class TestThreshold(unittest.TestCase):
    def test_pick(self):
        conf = np.array([0.1, 0.5, 0.95, 0.99, 0.999])
        bad = np.array([False, False, False, True, True])
        self.assertEqual(P.pick_threshold(conf, bad, [0.9, 0.98, 1.01]), 0.98)
        st = P.containment_stats(conf, bad, 0.98)
        self.assertEqual((st["bad_contained"], st["benign_contained"]), (2, 0))


if __name__ == "__main__":
    unittest.main()
