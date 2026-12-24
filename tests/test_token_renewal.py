"""World tokens last up to 30 days. The provider renews the one it minted, for
the same world, and says clearly what to do when it can't."""

import io
import json
import os
import stat
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError, URLError

from test_provider import _SECRETS, _Res, wz

DAY = 24 * 3600
SEARCH = ("wazoo_search", {"query": "x"})
REMEMBER = ("wazoo_remember", {"kind": "decision", "statement": "Use RDF."})


def _in(seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


class _Wazoo:
    """Both services: worlds-api takes the tokens in `valid`, wazoo-api mints more of them."""

    def __init__(self, *valid, mint_error=None, accept_minted=True, status=401):
        self.valid = set(valid)
        self.mint_error, self.accept_minted, self.status = mint_error, accept_minted, status
        self.calls = []  # (path, token, body)
        self.lock = threading.Lock()

    def __call__(self, req, timeout=None):
        path = req.get_full_url().split("/", 3)[3]
        token = (req.get_header("Authorization") or "").removeprefix("Bearer ")
        with self.lock:
            self.calls.append((path, token, (req.data or b"").decode()))
            number = len(self.mints())
        if path.endswith("/auth/tokens"):
            time.sleep(0.05)  # so that callers overlap
            if self.mint_error:
                raise self.mint_error
            secret = f"wzw_minted{number}"
            if self.accept_minted:
                self.valid.add(secret)
            return _Res({"token": {"token": secret, "uid": f"uid{number}", "expiresAt": _in(30 * DAY)}})
        if path == "v1/worlds":
            return _Res({"world": {"id": "w_created"}})
        if token not in self.valid:
            raise _http_error(self.status)
        return _Res({"results": [], "imported": {"quads": 3, "chunks": 0}})

    def mints(self):
        return [c for c in self.calls if c[0].endswith("/auth/tokens")]

    def world_calls(self):
        return [c for c in self.calls if c[0].startswith("worlds/")]


def _http_error(code):
    body = io.BytesIO(json.dumps({"error": {"message": "Missing or invalid API key"}}).encode())
    return HTTPError("https://wazoo.test", code, "err", {}, body)


class _RenewalTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = temp.name
        self.path = Path(self.home) / "wazoo" / "world.json"
        _SECRETS.clear()
        self.addCleanup(_SECRETS.clear)

    def state(self, **fields):
        self.path.parent.mkdir(exist_ok=True)
        self.path.write_text(json.dumps({"world_id": "w_1", "world_token": "wzw_old", **fields}), encoding="utf-8")

    def saved(self):
        return json.loads(self.path.read_text(encoding="utf-8"))

    def provider(self, **secrets):
        _SECRETS.clear()
        _SECRETS.update(secrets)
        p = wz.WazooMemoryProvider()
        p.initialize("s", hermes_home=self.home, agent_identity="main")
        return p

    def serve(self, wazoo):
        patch = mock.patch.object(wz._urlrequest, "urlopen", wazoo)
        patch.start()
        self.addCleanup(patch.stop)
        return wazoo

    def call(self, p, tool=SEARCH):
        return json.loads(p.handle_tool_call(*tool))


class TestRenewal(_RenewalTest):
    def test_provisioning_saves_uid_and_expiry(self):
        self.serve(_Wazoo())
        self.assertNotIn("error", self.call(self.provider(WAZOO_API_KEY="wzp_key")))
        saved = self.saved()
        self.assertEqual((saved["world_id"], saved["world_token"], saved["token_uid"]),
                         ("w_created", "wzw_minted1", "uid1"))
        self.assertTrue(wz._expires_within(saved["expires_at"], 30 * DAY))
        self.assertFalse(wz._expires_within(saved["expires_at"], 29 * DAY))

    def test_401_renews_for_the_same_world_and_resends_once(self):
        # world.json from an older version: no expires_at.
        self.state(note="keep me")
        api = self.serve(_Wazoo())
        out = self.call(self.provider(WAZOO_API_KEY="wzp_key"), REMEMBER)
        self.assertEqual(out, {"quads": 3, "chunks": 0})
        self.assertEqual([(path, token) for path, token, _ in api.calls],
                         [("worlds/w_1/import", "wzw_old"), ("v1/worlds/w_1/auth/tokens", "wzp_key"),
                          ("worlds/w_1/import", "wzw_minted1")])
        self.assertEqual(api.calls[0][2], api.calls[2][2])
        saved = self.saved()
        self.assertEqual((saved["world_id"], saved["world_token"], saved["token_uid"], saved["note"]),
                         ("w_1", "wzw_minted1", "uid1", "keep me"))
        self.assertIn("expires_at", saved)
        self.assertEqual([f.name for f in self.path.parent.iterdir() if f.name.startswith(".")], [])

        self.assertNotIn("error", self.call(self.provider(WAZOO_API_KEY="wzp_key")))  # after a restart
        self.assertEqual(len(api.mints()), 1)

    def test_renews_before_expiry(self):
        self.state(expires_at=_in(3600))
        api = self.serve(_Wazoo("wzw_old"))
        self.assertNotIn("error", self.call(self.provider(WAZOO_API_KEY="wzp_key")))
        self.assertEqual([c[1] for c in api.calls], ["wzp_key", "wzw_minted1"])

    def test_leaves_a_fresh_token_alone(self):
        self.state(expires_at=_in(20 * DAY))
        api = self.serve(_Wazoo("wzw_old"))
        self.assertNotIn("error", self.call(self.provider(WAZOO_API_KEY="wzp_key")))
        self.assertEqual([c[1] for c in api.calls], ["wzw_old"])

    def test_recall_renews_too(self):
        for queued in (False, True):
            with self.subTest(queued=queued):
                self.state()
                api = self.serve(_Wazoo())
                p = self.provider(WAZOO_API_KEY="wzp_key")
                if queued:
                    p.queue_prefetch("what did we decide?")
                    p._prefetch_thread.join(5)
                else:
                    p.prefetch("what did we decide?")
                self.assertEqual(api.world_calls()[-1][1], "wzw_minted1")

    @unittest.skipIf(os.name == "nt", "Windows has no POSIX file modes")
    def test_keeps_file_mode(self):
        for mode in (0o600, 0o640):
            with self.subTest(mode=oct(mode)):
                self.state()
                self.path.chmod(mode)
                self.serve(_Wazoo())
                self.call(self.provider(WAZOO_API_KEY="wzp_key"))
                self.assertEqual(self.saved()["world_token"], "wzw_minted1")
                self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), mode)

    def test_failed_save_keeps_the_old_file_and_uses_the_new_token(self):
        self.state()
        api = self.serve(_Wazoo())
        p = self.provider(WAZOO_API_KEY="wzp_key")
        with mock.patch.object(wz.os, "replace", side_effect=PermissionError), \
                self.assertLogs(wz.logger, "WARNING") as logs:
            self.assertNotIn("error", self.call(p))
            self.assertNotIn("error", self.call(p))
        self.assertEqual(self.saved()["world_token"], "wzw_old")
        self.assertEqual((len(api.mints()), len(logs.output)), (1, 1))
        self.assertEqual([f.name for f in self.path.parent.iterdir() if f.name.startswith(".")], [])

    def test_does_not_overwrite_a_file_about_another_world(self):
        self.state()
        self.serve(_Wazoo())
        p = self.provider(WAZOO_API_KEY="wzp_key")
        self.state(world_id="w_other", world_token="wzw_other")
        self.assertNotIn("error", self.call(p))
        self.assertEqual((self.saved()["world_id"], self.saved()["world_token"]), ("w_other", "wzw_other"))


class TestSharedRenewal(_RenewalTest):
    def together(self, providers):
        outs = []
        threads = [threading.Thread(target=lambda p=p: outs.append(self.call(p))) for p in providers]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertEqual(outs, [{"results": []}] * len(providers))

    def test_threads_mint_one_token(self):
        self.state()
        api = self.serve(_Wazoo())
        self.together([self.provider(WAZOO_API_KEY="wzp_key")] * 8)
        self.assertEqual(len(api.mints()), 1)

    def test_threads_share_a_token_that_could_not_be_saved(self):
        self.state()
        api = self.serve(_Wazoo())
        with mock.patch.object(wz.os, "replace", side_effect=PermissionError), self.assertLogs(wz.logger, "WARNING"):
            self.together([self.provider(WAZOO_API_KEY="wzp_key")] * 8)
        self.assertEqual(len(api.mints()), 1)

    def test_processes_mint_one_token(self):
        # Separate providers share only the files, like separate processes.
        self.state()
        api = self.serve(_Wazoo())
        self.together([self.provider(WAZOO_API_KEY="wzp_key") for _ in range(4)])
        self.assertEqual(len(api.mints()), 1)

    def test_takes_a_token_another_process_saved(self):
        # Works without a platform key.
        self.state()
        api = self.serve(_Wazoo("wzw_theirs"))
        p = self.provider()
        self.state(world_token="wzw_theirs", expires_at=_in(30 * DAY))
        self.assertNotIn("error", self.call(p))
        self.assertEqual(api.mints(), [])

    def test_skips_a_saved_token_that_expired(self):
        self.state()
        api = self.serve(_Wazoo())
        p = self.provider(WAZOO_API_KEY="wzp_key")
        self.state(world_token="wzw_theirs", expires_at=_in(-DAY))
        self.assertNotIn("error", self.call(p))
        self.assertEqual([c[1] for c in api.world_calls()], ["wzw_old", "wzw_minted1"])

    def test_goes_on_when_the_lock_is_never_released(self):
        self.state()
        self.serve(_Wazoo())
        p = self.provider(WAZOO_API_KEY="wzp_key")
        with wz._file_lock(self.path.with_suffix(".lock")), mock.patch.object(wz, "STATE_LOCK_SECONDS", 0.1):
            self.assertNotIn("error", self.call(p))


class TestRenewalImpossible(_RenewalTest):
    def rejected(self, p, times=3, level="ERROR"):
        """Call several times; return the last tool error and the log lines."""
        with self.assertLogs(wz.logger, "DEBUG") as logs:
            for _ in range(times):
                out = self.call(p)
            p.prefetch("what did we decide?")
        lines = [line for line in logs.output if line.startswith(level)]
        self.assertNotRegex("\n".join(logs.output) + json.dumps(out), "wz[wp]_")
        return out.get("error", ""), lines

    def test_without_platform_key_says_how_to_replace_the_token(self):
        self.state()
        api = self.serve(_Wazoo())
        error, lines = self.rejected(self.provider())
        self.assertEqual(len(lines), 1)
        for text in (error, lines[0]):
            self.assertIn("expired", text)
            self.assertIn("Set WAZOO_API_KEY", text)
            self.assertIn("WORLDS_TOKEN", text)
            self.assertIn("w_1", text)
        self.assertEqual({c[0] for c in api.calls}, {"worlds/w_1/search"})
        self.assertEqual(len(api.calls), 4)  # nothing is resent

    def test_failed_renewal_is_logged_once_and_not_repeated(self):
        for failure, reason in ((_http_error(401), "answered 401"), (_http_error(404), "answered 404"),
                                (URLError("down"), "can't be reached"),
                                (ValueError("Invalid header value b'Bearer wzp_key'"), "ValueError")):
            with self.subTest(reason=reason):
                self.state()
                api = self.serve(_Wazoo(mint_error=failure))
                error, lines = self.rejected(self.provider(WAZOO_API_KEY="wzp_key"))
                self.assertIn(reason, error)
                self.assertEqual((len(lines), len(api.mints())), (1, 1))
                self.assertEqual(self.saved()["world_token"], "wzw_old")
                self.assertFalse(any(c[0] == "v1/worlds" for c in api.calls))  # never a second world

    def test_tries_again_after_a_while(self):
        self.state()
        api = self.serve(_Wazoo(mint_error=URLError("down")))
        p = self.provider(WAZOO_API_KEY="wzp_key")
        self.rejected(p, times=1)
        api.mint_error = None
        later = time.monotonic() + wz.RENEW_RETRY_SECONDS + 1
        with mock.patch.object(wz.time, "monotonic", return_value=later):
            self.assertNotIn("error", self.call(p))

    def test_rejected_new_token_does_not_loop(self):
        self.state()
        api = self.serve(_Wazoo(accept_minted=False))
        error, lines = self.rejected(self.provider(WAZOO_API_KEY="wzp_key"))
        self.assertIn("rejected too", error)
        self.assertEqual((len(lines), len(api.mints())), (1, 1))
        self.assertEqual(len(api.world_calls()), 5)  # four calls, one of them resent

    def test_failed_early_renewal_warns_once_and_keeps_working(self):
        for secrets in ({}, {"WAZOO_API_KEY": "wzp_key"}):
            with self.subTest(secrets=list(secrets)):
                self.state(expires_at=_in(3600))
                self.serve(_Wazoo("wzw_old", mint_error=_http_error(500)))
                error, lines = self.rejected(self.provider(**secrets), level="WARNING")
                self.assertEqual((error, len(lines)), ("", 1))
                self.assertIn("expires at", lines[0])

    def test_never_replaces_a_token_the_user_set(self):
        self.state()
        before = self.path.read_text(encoding="utf-8")
        api = self.serve(_Wazoo())
        error, lines = self.rejected(self.provider(WORLDS_TOKEN="wzw_mine", WORLD_ID="w_1", WAZOO_API_KEY="wzp_key"))
        self.assertIn("set it as WORLDS_TOKEN", error)
        self.assertEqual((len(lines), api.mints()), (1, []))
        self.assertEqual({c[1] for c in api.calls}, {"wzw_mine"})
        self.assertEqual(self.path.read_text(encoding="utf-8"), before)

    def test_403_does_not_renew(self):
        self.state()
        api = self.serve(_Wazoo(status=403))
        self.assertIn("Wazoo API error 403", self.call(self.provider(WAZOO_API_KEY="wzp_key"))["error"])
        self.assertEqual(len(api.calls), 1)


class TestExpiry(unittest.TestCase):
    def test_unknown_expiry_is_not_near(self):
        for value in ("", "soon"):
            self.assertFalse(wz._expires_within(value, DAY))

    def test_time_without_a_zone_is_utc(self):
        self.assertTrue(wz._expires_within(_in(60)[:-1], 120))
        self.assertFalse(wz._expires_within(_in(3600)[:-1], 120))


if __name__ == "__main__":
    unittest.main()
