"""Kiểm thử logic API: ml/.venv/Scripts/python.exe platform/api/test_logic.py"""
import math
import unittest
from datetime import datetime, timezone

import evidence as E
import logic as L

BASE = datetime(2026, 10, 1, tzinfo=timezone.utc)


def ev(t, s, d, user="U1@D", dst_user=None, auth="Kerberos", ok=True):
    return {"time": t, "src_comp": s, "dst_comp": d, "user": user, "dst_user": dst_user or user,
            "auth_type": auth, "logon_type": "Network", "auth_orient": "LogOn", "success": ok}


class TestFilters(unittest.TestCase):
    def test_same_field_or_other_field_and(self):
        must, _ = L.filter_clauses([("severity", "low"), ("severity", "high"), ("user", "U1")], [], L.ALERT_FIELDS)
        self.assertIn({"terms": {"severity": ["low", "high"]}}, must)
        self.assertIn({"terms": {"user": ["U1"]}}, must)

    def test_new_status_includes_missing_field(self):
        must, _ = L.filter_clauses([("status", "new")], [], L.ALERT_FIELDS)
        self.assertEqual(must[0]["bool"]["should"][1], {"bool": {"must_not": {"exists": {"field": "status"}}}})

    def test_skip_own_facet(self):
        must, _ = L.filter_clauses([("severity", "low"), ("user", "U1")], [], L.ALERT_FIELDS, skip="severity")
        self.assertEqual(must, [{"terms": {"user": ["U1"]}}])

    def test_unknown_field_rejected(self):
        with self.assertRaises(ValueError):
            L.filter_clauses([("password", "x")], [], L.ALERT_FIELDS)

    def test_bad_pair_rejected(self):
        with self.assertRaises(ValueError):
            L.split_pairs(["severity"])

    def test_pair_keeps_colons_in_value(self):
        self.assertEqual(L.split_pairs(["user:a:b"]), [("user", "a:b")])

    def test_short_alert_id_is_searchable(self):
        c = L.text_clauses("A-55AA4799", L.ALERT_TEXT_FIELDS)
        self.assertEqual(c[0]["bool"]["should"][0]["prefix"]["alert_id"]["value"], "55AA4799")


class TestRow(unittest.TestCase):
    def test_day_hour_and_default_status(self):
        a = {"alert_id": "55aa4799-1306-5307-9425-2562adbf539f", "timestamp": "2026-10-13T10:00:00Z",
             "severity": "low", "user": "U", "anomaly_score": 0.9, "features": {"n_fail": 10, "n_events": 7912}}
        r = L.to_row(a, {}, BASE)
        self.assertEqual((r["day"], r["hour"], r["status"], r["short"]), (12, 10, "new", "A-55AA4799"))
        self.assertIn("7,912", r["desc"])


    def test_window_starts_on_the_hour(self):
        self.assertEqual(L.window_start("2026-10-30T23:00:09Z", BASE), 29 * 86400 + 23 * 3600)


class TestBaseline(unittest.TestCase):
    B = {"features": ["n_events", "fail_ratio"], "log1p_features": ["n_events"], "min_windows": 10,
         "user_windows": {"A": 20, "B": 3}, "user_mean": {"A": [2.0, 0.1], "B": [9.0, 0.9]},
         "user_std": {"A": [1.0, 0.5], "B": [1.0, 1.0]}, "peer_mean": {"0": [1.0, 0.0]}, "peer_std": {"0": [0.5, 0.25]}}

    def test_user_with_history_uses_own_baseline(self):
        rows, src = L.feature_table({"user": "A", "features": {"n_events": 99, "fail_ratio": 0.6, "peer_group": 0}}, self.B)
        self.assertEqual(src, "user")
        by = {r["name"]: r for r in rows}
        self.assertAlmostEqual(by["n_events"]["z"], round(math.log1p(99) - 2.0, 1))
        self.assertEqual(by["n_events"]["user"], round(math.expm1(2.0), 3))
        self.assertEqual(by["fail_ratio"]["z"], 1.0)

    def test_short_history_falls_back_to_peer_like_model(self):
        rows, src = L.feature_table({"user": "B", "features": {"n_events": 99, "peer_group": 0}}, self.B)
        self.assertEqual(src, "peer")
        self.assertIsNone(rows[0]["user"])
        self.assertAlmostEqual(rows[0]["z"], round((math.log1p(99) - 1.0) / 0.5, 1))


class TestPlural(unittest.TestCase):
    B = {"features": ["n_fail", "peak_per_min"], "log1p_features": ["n_fail", "peak_per_min"], "min_windows": 10,
         "user_windows": {"A": 20}, "user_mean": {"A": [0.0, 0.0]}, "user_std": {"A": [0.25, 0.25]},
         "peer_mean": {"0": [0.0, 0.0]}, "peer_std": {"0": [0.25, 0.25]}}

    def test_singular_and_plural_in_reason(self):
        one = L.reason({"user": "A", "features": {"n_fail": 1, "peak_per_min": 1, "peer_group": 0}}, self.B)
        many = L.reason({"user": "A", "features": {"n_fail": 7, "peak_per_min": 30, "peer_group": 0}}, self.B)
        self.assertIn("1 failure,", one)
        self.assertIn("1 event/min at peak", one)
        self.assertIn("7 failures,", many)
        self.assertIn("30 events/min at peak", many)

    def test_singular_in_description(self):
        _, d = L.describe({"features": {"n_fail": 1, "n_events": 1, "distinct_dst": 2}}, {})
        self.assertIn("1 failure / 1 event · 2 destination hosts", d)


class TestAlertName(unittest.TestCase):
    RULES = {"r1": {"title": "Nhiều lần thất bại"}}

    def test_evidence_name_comes_first(self):
        self.assertEqual(L.alert_name({"new_ntlm_edges": 1, "rule_id": "r1", "features": {}}, self.RULES), "NTLM Login Between New Host Pair")

    def test_rule_then_top_feature(self):
        self.assertEqual(L.alert_name({"rule_id": "r1", "features": {"top_feature": "new_dst"}}, self.RULES), "Nhiều lần thất bại")
        self.assertEqual(L.alert_name({"rule_id": None, "features": {"top_feature": "new_dst"}}, self.RULES), "User Login to New Destination Host")

    def test_every_alert_gets_a_name(self):
        self.assertEqual(L.alert_name({"features": {"top_feature": "feature_la"}}, {}), "Anomalous Authentication Behavior")
        self.assertEqual(L.alert_name({}, {}), "Anomalous Authentication Behavior")

    def test_no_raw_feature_name_in_title(self):
        title, _ = L.describe({"features": {"top_feature": "new_src"}}, {})
        self.assertNotIn("new_src", title)


class TestQueueGroups(unittest.TestCase):
    @staticmethod
    def row(user, day, hour, sev):
        return {"user": user, "day": day, "hour": hour, "severity": sev, "id": f"{user}{day}{hour}"}

    def test_groups_by_user_day_and_counts(self):
        g = L.group_queue([self.row("A", 21, 9, "low"), self.row("A", 21, 3, "critical"), self.row("A", 22, 1, "low")])
        self.assertEqual([(x["user"], x["day"], x["n"]) for x in g], [("A", 21, 2), ("A", 22, 1)])
        self.assertEqual(g[0]["id"], "A213")

    def test_most_severe_group_first_then_newest(self):
        g = L.group_queue([self.row("A", 25, 1, "low"), self.row("B", 21, 1, "critical"), self.row("C", 22, 1, "critical")])
        self.assertEqual([x["user"] for x in g], ["C", "B", "A"])


class TestEvidence(unittest.TestCase):
    def build(self, rows, hist=None, **kw):
        return E.build_evidence([ev(t, s, d, **a) for t, s, d, a in rows], hist or {}, "U1@D", **kw)

    def test_new_ntlm_success_edge_ranks_first_and_is_high(self):
        r = self.build([(1, "A", "B", {}), (2, "X", "Y", {"auth": "NTLM"})], {("A", "B"): {"Kerberos": 9}})
        self.assertEqual(r["priority"], "high")
        self.assertEqual(r["ranked_pairs"][0], ["X", "Y"])
        self.assertEqual({i["value"] for i in r["iocs"]}, {"X", "Y", "U1@D"})

    def test_failed_ntlm_is_not_high(self):
        r = self.build([(1, "X", "Y", {"auth": "NTLM", "ok": False})])
        self.assertEqual(r["priority"], "medium")
        self.assertEqual(r["new_ntlm_edges"], 0)

    def test_known_pair_with_first_ntlm_is_auth_shift(self):
        r = self.build([(1, "A", "B", {"auth": "NTLM"})], {("A", "B"): {"Kerberos": 5}})
        self.assertTrue(r["edges"][0]["auth_shift"])
        self.assertFalse(r["edges"][0]["is_new"])

    def test_known_pairs_only_is_low(self):
        r = self.build([(1, "A", "B", {})], {("A", "B"): {"Kerberos": 5}})
        self.assertEqual(r["priority"], "low")
        self.assertEqual(r["iocs"], [])

    def test_local_logon_ignored(self):
        self.assertEqual(self.build([(1, "A", "A", {"auth": "NTLM"})])["total_edges"], 0)

    def test_identity_change_ignores_service_accounts(self):
        r = self.build([(1, "A", "A", {"dst_user": "SYSTEM@C1"}), (2, "A", "A", {"dst_user": "C9$@D"}), (3, "A", "A", {"dst_user": "U2@D"})])
        self.assertEqual([x["dst_user"] for x in r["identity_changes"]], ["U2@D"])

    def test_threshold_k(self):
        rows = [(1, "X", "Y", {"auth": "NTLM"})]
        self.assertEqual(self.build(rows, k=2)["priority"], "medium")


class TestReason(unittest.TestCase):
    B = {"features": ["new_dst", "fail_ratio"], "log1p_features": ["new_dst"], "min_windows": 10,
         "user_windows": {"A": 20}, "user_mean": {"A": [0.0, 0.1]}, "user_std": {"A": [0.25, 0.25]},
         "peer_mean": {"0": [0.5, 0.2]}, "peer_std": {"0": [0.5, 0.25]}}

    def test_names_the_most_deviating_features_in_words(self):
        r = L.reason({"user": "A", "features": {"new_dst": 7, "fail_ratio": 0.9, "peer_group": 0}}, self.B)
        self.assertTrue(r.startswith("7 new destination hosts, usually 0"), r)
        self.assertIn("failure rate 90%, usually 10%", r)

    def test_peer_baseline_is_named(self):
        r = L.reason({"user": "NEW", "features": {"new_dst": 7, "peer_group": 0}}, self.B)
        self.assertIn("peer group usually", r)

    def test_mild_deviation_falls_back(self):
        r = L.reason({"user": "A", "features": {"new_dst": 0, "fail_ratio": 0.1, "peer_group": 0}}, self.B)
        self.assertEqual(r, "Several behaviors deviate slightly from the usual pattern")


class TestTrace(unittest.TestCase):
    def test_chain_needs_increasing_time(self):
        t = L.build_trace([ev(10, "A", "B"), ev(20, "B", "C"), ev(30, "C", "D")], set(), "U1@D")
        self.assertEqual(t["kind"], "chain")
        self.assertEqual([n["name"] for n in t["nodes"]], ["A", "B", "C", "D"])
        self.assertEqual(t["nodes"][1]["role"], "pivot 1")

    def test_out_of_order_edges_are_not_a_chain(self):
        t = L.build_trace([ev(10, "B", "C"), ev(20, "A", "B")], set(), "U1@D")
        self.assertEqual(t["kind"], "fanout")

    def test_chain_does_not_revisit_a_host(self):
        chain = L.longest_chain([ev(1, "A", "B"), ev(2, "B", "A"), ev(3, "A", "C")])
        names = [chain[0]["src_comp"]] + [e["dst_comp"] for e in chain]
        self.assertEqual(len(names), len(set(names)))

    def test_failures_and_local_logons_ignored(self):
        t = L.build_trace([ev(1, "A", "A"), ev(2, "A", "B", ok=False)], set(), "U1@D")
        self.assertEqual(t["kind"], "empty")

    def test_flags(self):
        t = L.build_trace([ev(1, "A", "B", dst_user="U2@D"), ev(2, "B", "C", auth="NTLM")], {("A", "B")}, "U1@D")
        self.assertEqual([h["level"] for h in t["hops"]], ["bad", "bad"])
        self.assertIn("U2@D", t["hops"][0]["flag"])
        self.assertNotIn("New host pair", t["hops"][0]["flag"])

    def test_fanout_picks_busiest_source(self):
        t = L.build_trace([ev(1, "A", "B"), ev(1, "S", "X"), ev(1, "S", "Y")], set(), "U1@D")
        self.assertEqual(t["nodes"][0]["name"], "S")
        self.assertEqual(len(t["hops"]), 2)


if __name__ == "__main__":
    unittest.main(verbosity=1)
