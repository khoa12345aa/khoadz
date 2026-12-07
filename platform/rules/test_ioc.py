"""Kiểm thử luật IOC trên dữ liệu tự tạo.  python -m unittest test_ioc"""
import unittest

import pandas as pd

import engine as E
from ioc import RULE, ioc_alerts, start_day


class TestIoc(unittest.TestCase):
    def test_start_day(self):
        self.assertEqual(start_day("2026-10-15T00:00:00Z"), 14)   # đúng nửa đêm: cả ngày 14 sau lúc duyệt
        self.assertEqual(start_day("2026-10-15T02:30:00Z"), 15)   # giữa ngày: bắt đầu từ ngày đầy đủ kế tiếp

    def test_only_after_start_and_only_ioc_hosts(self):
        auth = pd.DataFrame({"day": [10, 12, 13, 13], "user.name": ["U1@DOM1", "U1@DOM1", "U2@DOM1", "U3@DOM1"],
                             "source.address": ["C1", "C1", "C1", "C2"], "destination.address": ["C5"] * 4, "n": [1, 1, 3, 1]})
        al = ioc_alerts(E.load_rules()[RULE], auth, {"C1": 12}, last=13)
        self.assertEqual(sorted(zip(al["day"], al["entity"])), [(12, "C1"), (13, "C1")])
        self.assertEqual(len(ioc_alerts(E.load_rules()[RULE], auth, {}, last=13)), 0)


if __name__ == "__main__":
    unittest.main()
