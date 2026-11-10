"""Kiểm thử Agent với model và ES giả, không tốn phí: ml/.venv/Scripts/python.exe platform/agent/test_agent.py"""
import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1] / "api")]

from langchain_core.messages import AIMessage  # noqa: E402

import ueba_agent as U  # noqa: E402

BASE = datetime(2026, 10, 1, tzinfo=timezone.utc)
ALERT = {"alert_id": "55aa4799-1306-5307-9425-2562adbf539f", "timestamp": "2026-10-13T10:00:09Z", "user": "U1@D",
         "src_host": "C1", "dst_host": "C2", "severity": "low", "anomaly_score": 0.9, "rule_id": None, "mitre": {},
         "features": {"n_events": 10, "n_fail": 0, "distinct_dst": 2, "peer_group": 0, "top_feature": "n_events"}}
GOOD = {"summary": "Insufficient evidence", "explanation": "x", "confidence": 0.5, "recommended_action": "y", "requires_approval": True}
WINDOW_START = 12 * 86400 + 10 * 3600


def ai(*calls, stop="tool_use"):
    return AIMessage(content="", tool_calls=[{"name": n, "args": a, "id": f"t{i}", "type": "tool_call"} for i, (n, a) in enumerate(calls)],
                     response_metadata={"stop_reason": stop}, usage_metadata={"input_tokens": 10, "output_tokens": 2, "total_tokens": 12})


class FakeLLM:
    def __init__(self, replies):
        self.replies, self.seen = list(replies), []

    def invoke(self, msgs):
        self.seen.append(list(msgs))
        return self.replies.pop(0)


class FakeES:
    def __init__(self):
        self.queries = []

    def search(self, index, **kw):
        self.queries.append((index, kw))
        aggs = kw.get("aggs", {})
        empty = {"buckets": [], "value": 0, "doc_count": 0, "dst": {"buckets": []}}
        return {"hits": {"total": {"value": 0}, "hits": []}, "aggregations": {k: dict(empty) for k in aggs}}


def agent(replies, es=None):
    llm = FakeLLM(replies)
    return U.UebaAgent(es or FakeES(), "logs", "alerts", BASE, None, {}, {"behaviors": {}}, "m", "k", None, llm=llm), llm


class TestLoop(unittest.TestCase):
    def test_finishes_on_valid_submit(self):
        a, _ = agent([ai(("get_window_summary", {})), ai((U.SUBMIT, GOOD))])
        r = a.run(ALERT)
        self.assertEqual(r["analysis"], GOOD)
        self.assertEqual(r["run"]["rounds"], 2)
        self.assertEqual(r["run"]["tokens"], {"input": 20, "output": 4})
        self.assertEqual([s["title"] for s in r["run"]["steps"]], [U.TITLES["get_window_summary"], "Drafting conclusion"])

    def test_invalid_submit_is_returned_to_model(self):
        a, llm = agent([ai((U.SUBMIT, {**GOOD, "confidence": 2})), ai((U.SUBMIT, GOOD))])
        self.assertEqual(a.run(ALERT)["run"]["rounds"], 2)
        self.assertIn("confidence", llm.seen[1][-1].content)

    def test_stops_after_max_rounds(self):
        a, llm = agent([ai(("get_user_history", {}))] * (U.MAX_ROUNDS + 3))
        with self.assertRaises(U.AgentError):
            a.run(ALERT)
        self.assertEqual(len(llm.seen), U.MAX_ROUNDS)

    def test_last_round_tells_model_to_finish(self):
        a, llm = agent([ai(("get_user_history", {}))] * U.MAX_ROUNDS)
        with self.assertRaises(U.AgentError):
            a.run(ALERT)
        self.assertIn(U.SUBMIT, llm.seen[U.MAX_ROUNDS - 1][-1].content)

    def test_refusal_and_truncation_raise(self):
        for stop in ("refusal", "max_tokens"):
            a, _ = agent([ai(stop=stop)])
            with self.assertRaises(U.AgentError):
                a.run(ALERT)

    def test_unknown_tool_and_bad_args_do_not_crash(self):
        a, llm = agent([ai(("drop_index", {}), ("get_user_history", {"days": "abc"})), ai((U.SUBMIT, GOOD))])
        a.run(ALERT)
        msgs = llm.seen[1][-2:]
        self.assertTrue(all(m.status == "error" for m in msgs))


class TestNoLeak(unittest.TestCase):
    def inv(self, es):
        return U.Investigation(ALERT, es, "logs", "alerts", BASE, None, {"behaviors": {}})

    def test_tools_never_read_after_alert_window(self):
        es = FakeES()
        i = self.inv(es)
        i.get_window_summary()
        i.get_user_history(7)
        for _, kw in es.queries:
            r = kw["query"]["bool"]["filter"][1]["range"]["time"]
            self.assertLessEqual(r["lt"], WINDOW_START + 3600)

    def test_prior_alerts_strictly_before(self):
        es = FakeES()
        self.inv(es).get_prior_alerts()
        self.assertEqual(es.queries[0][1]["query"]["bool"]["filter"][1]["range"]["timestamp"], {"lt": ALERT["timestamp"]})

    def test_no_query_or_prompt_touches_redteam(self):
        es = FakeES()
        i = self.inv(es)
        i.get_window_summary()
        i.get_user_history()
        i.get_prior_alerts()
        self.assertNotIn("redteam", json.dumps([q[1] for q in es.queries], default=str))
        self.assertNotIn("redteam", U.alert_prompt(ALERT, {}, BASE) + U.SYSTEM + json.dumps(U.TOOLS))


class TestAudit(unittest.TestCase):
    def es(self):
        return U.AuditedES(FakeES(), "logs", 1000, "alerts", "2026-10-13T10:00:09Z")

    @staticmethod
    def q(field, value):
        return {"bool": {"filter": [{"range": {field: {"lt": value}}}]}}

    def test_allows_and_logs_query_within_limit(self):
        e = self.es()
        e.search(index="logs", query=self.q("time", 1000))
        e.search(index="alerts", query=self.q("timestamp", "2026-10-13T10:00:09Z"))
        self.assertEqual(len(e.log), 2)

    def test_blocks_future_data_missing_bound_and_redteam(self):
        bad = [("logs", {"query": self.q("time", 1001)}), ("logs", {"query": {"term": {"user": "U"}}}),
               ("alerts", {"query": self.q("timestamp", "2026-10-14T00:00:00Z")}),
               ("logs", {"query": {"bool": {"filter": [{"range": {"time": {"lt": 5}}}, {"term": {"redteam": True}}]}}}),
               ("logs", {"query": self.q("time", 5), "aggs": {"x": {"terms": {"field": "redteam"}}}})]
        for index, kw in bad:
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                self.es().search(index=index, **kw)


class TestValidate(unittest.TestCase):
    def test_rejects_bad_fields(self):
        self.assertIsNone(U.validate_analysis(GOOD))
        for bad in ({"summary": ""}, {"confidence": True}, {"confidence": -1}, {"requires_approval": "yes"}, {"explanation": "x" * 3001}):
            self.assertIsNotNone(U.validate_analysis({**GOOD, **bad}), bad)


if __name__ == "__main__":
    unittest.main(verbosity=1)
