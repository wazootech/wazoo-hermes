"""A busy worlds-api answers 503 SERVER_BUSY before running the request, so the
provider sends it once more after Retry-After. Nothing else is retried."""

import io
import json
import unittest
from email.message import Message
from unittest import mock
from urllib.error import HTTPError

from test_provider import _Res, make_provider, wz

BUSY = {"error": {"code": "SERVER_BUSY", "message": "busy"}}


def _error(code, body, retry_after=None):
    headers = Message()
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return HTTPError("https://data.test", code, "err", headers, io.BytesIO(json.dumps(body).encode()))


class _Sequence:
    """A urlopen that answers each call with the next reply."""

    def __init__(self, *replies):
        self.replies = list(replies)
        self.bodies = []

    def __call__(self, req, timeout=None):
        self.bodies.append((req.data or b"").decode())
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return _Res(reply)


def _sparql(seq):
    p = make_provider()
    with mock.patch.object(wz._urlrequest, "urlopen", seq), mock.patch.object(wz.time, "sleep") as sleep:
        out = json.loads(p.handle_tool_call("wazoo_sparql", {"query": "SELECT ?s WHERE { ?s ?p ?o }"}))
    return out, [c.args[0] for c in sleep.call_args_list]


class TestServerBusy(unittest.TestCase):
    def test_retries_once_after_retry_after(self):
        rows = {"head": {"vars": ["s"]}, "results": {"bindings": [{"s": {"value": "x"}}]}}
        seq = _Sequence(_error(503, BUSY, "1"), rows)
        out, sleeps = _sparql(seq)
        self.assertEqual(out, {"rows": [{"s": "x"}]})
        self.assertEqual(sleeps, [1.0])
        self.assertEqual(len(seq.bodies), 2)
        self.assertEqual(seq.bodies[0], seq.bodies[1])

    def test_second_busy_is_an_error(self):
        seq = _Sequence(_error(503, BUSY, "1"), _error(503, BUSY, "1"))
        out, sleeps = _sparql(seq)
        self.assertIn("busy", out["error"])
        self.assertEqual(len(seq.bodies), 2)
        self.assertEqual(sleeps, [1.0])

    def test_other_errors_are_not_retried_and_keep_their_message(self):
        for code, body in ((503, {"error": {"code": "OTHER", "message": "down"}}),
                           (429, {"error": {"code": "RATE_LIMITED", "message": "slow down"}}),
                           (500, {"error": {"message": "boom"}})):
            with self.subTest(code=code):
                seq = _Sequence(_error(code, body, "1"), {"boolean": True})
                out, sleeps = _sparql(seq)
                self.assertIn(body["error"]["message"], out["error"])
                self.assertEqual(len(seq.bodies), 1)
                self.assertEqual(sleeps, [])

    def test_retry_after_is_capped_and_defaults_to_one(self):
        self.assertEqual(wz._retry_after_seconds("2"), 2.0)
        self.assertEqual(wz._retry_after_seconds("60"), 5.0)
        self.assertEqual(wz._retry_after_seconds("-1"), 0.0)
        self.assertEqual(wz._retry_after_seconds(None), 1.0)
        self.assertEqual(wz._retry_after_seconds("nan"), 1.0)
        self.assertEqual(wz._retry_after_seconds("Wed, 21 Oct 2026 07:28:00 GMT"), 1.0)


if __name__ == "__main__":
    unittest.main()
