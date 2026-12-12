# -*- coding: utf-8 -*-
"""Host 调用者身份判定的确定性单测（不依赖真实跨账户登录）。

覆盖 GPT 要求的失败关闭矩阵：
  SID 合法 + 会话相同        → 允许
  SID 合法 + 会话不同        → 拒绝
  SID 合法 + 调用者会话未知  → 拒绝
  SID 合法 + Host 会话未知   → 拒绝
  PID 取不到                 → 拒绝
  SID 取不到                 → 拒绝

跑法（仓库根）：
    python -m unittest discover -s SiphonGe-Windows/build -p "test_host_peer.py" -v
"""

import sys
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parent.parent / "app"
sys.path.insert(0, str(APP))

import webui_host as host  # noqa: E402

ME = "S-1-5-21-1111-2222-3333-1001"
ADMIN = "S-1-5-32-544"
STRANGER = "S-1-5-21-1111-2222-3333-2002"


class PeerDecisionTest(unittest.TestCase):
    def allowed(self):
        return {ADMIN, ME}

    def test_same_session_allows(self):
        ok, why = host.peer_decision(ME, 1, 1, self.allowed())
        self.assertTrue(ok, why)

    def test_admin_same_session_allows(self):
        ok, why = host.peer_decision(ADMIN, 1, 1, self.allowed())
        self.assertTrue(ok, why)

    def test_different_session_denies(self):
        ok, why = host.peer_decision(ME, 2, 1, self.allowed())
        self.assertFalse(ok)
        self.assertIn("会话", why)

    def test_peer_session_unknown_denies(self):
        ok, _ = host.peer_decision(ME, -1, 1, self.allowed())
        self.assertFalse(ok, "调用者会话取不到时必须拒绝")

    def test_own_session_unknown_denies(self):
        ok, _ = host.peer_decision(ME, 1, -1, self.allowed())
        self.assertFalse(ok, "Host 会话取不到时必须拒绝")

    def test_unknown_sid_denies(self):
        ok, _ = host.peer_decision("", 1, 1, self.allowed())
        self.assertFalse(ok)

    def test_stranger_denies(self):
        ok, _ = host.peer_decision(STRANGER, 1, 1, self.allowed())
        self.assertFalse(ok)


class CallerGateTest(unittest.TestCase):
    """打桩进程查询，验证 caller_sid_allowed 的整条判定链。"""

    def setUp(self):
        self._saved = (host._tcp_owner_pid, host._sid_of_pid, host._session_of_pid,
                       host._own_sid, host._own_session)
        host._own_sid = lambda: ME

    def tearDown(self):
        (host._tcp_owner_pid, host._sid_of_pid, host._session_of_pid,
         host._own_sid, host._own_session) = self._saved

    def test_pid_missing_denies(self):
        host._tcp_owner_pid = lambda *a: 0
        ok, detail = host.caller_sid_allowed("127.0.0.1", 50000, "127.0.0.1", 17988)
        self.assertFalse(ok)
        self.assertIn("SID", detail)

    def test_sid_missing_denies(self):
        host._tcp_owner_pid = lambda *a: 4242
        host._sid_of_pid = lambda pid: ""
        host._session_of_pid = lambda pid: 1
        ok, _ = host.caller_sid_allowed("127.0.0.1", 50000, "127.0.0.1", 17988)
        self.assertFalse(ok)

    def test_valid_sid_same_session_allows(self):
        host._tcp_owner_pid = lambda *a: 4242
        host._sid_of_pid = lambda pid: ME
        host._session_of_pid = lambda pid: 1
        host._own_session = lambda: 1
        ok, detail = host.caller_sid_allowed("127.0.0.1", 50000, "127.0.0.1", 17988)
        self.assertTrue(ok, detail)

    def test_valid_sid_peer_session_unknown_denies(self):
        host._tcp_owner_pid = lambda *a: 4242
        host._sid_of_pid = lambda pid: ME
        host._session_of_pid = lambda pid: -1
        host._own_session = lambda: 1
        ok, _ = host.caller_sid_allowed("127.0.0.1", 50000, "127.0.0.1", 17988)
        self.assertFalse(ok, "SID 合法但会话未知时必须拒绝")

    def test_valid_sid_own_session_unknown_denies(self):
        host._tcp_owner_pid = lambda *a: 4242
        host._sid_of_pid = lambda pid: ME
        host._session_of_pid = lambda pid: 1
        host._own_session = lambda: -1
        ok, _ = host.caller_sid_allowed("127.0.0.1", 50000, "127.0.0.1", 17988)
        self.assertFalse(ok, "SID 合法但 Host 会话未知时必须拒绝")

    def test_valid_sid_other_session_denies(self):
        host._tcp_owner_pid = lambda *a: 4242
        host._sid_of_pid = lambda pid: ME
        host._session_of_pid = lambda pid: 7
        host._own_session = lambda: 1
        ok, _ = host.caller_sid_allowed("127.0.0.1", 50000, "127.0.0.1", 17988)
        self.assertFalse(ok)

    def test_stranger_sid_denies(self):
        host._tcp_owner_pid = lambda *a: 4242
        host._sid_of_pid = lambda pid: STRANGER
        host._session_of_pid = lambda pid: 1
        host._own_session = lambda: 1
        ok, _ = host.caller_sid_allowed("127.0.0.1", 50000, "127.0.0.1", 17988)
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
