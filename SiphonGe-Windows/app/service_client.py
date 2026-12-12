"""siphonge-svc 的控制客户端（零第三方依赖）。

为什么不用 socket 直连：CPython 在 Windows 上不提供 `socket.AF_UNIX`（本机 3.13 实测
AttributeError），而服务端的 IPC 正是 AF_UNIX 上的 HTTP。服务本身已经带了一个
命令行客户端 `siphonge-svc.exe -ctl <verb>`，它走的是同一套白名单接口，所以这里
直接复用它 —— 不新增权限面，也不需要额外的库或驱动。

白名单（与服务端 ipc.go 一致）：
    status | proxy-on | proxy-off | restart | tun-on | tun-off | stop | configs
    tun-smoke | tun-smoke-dry | tun-report
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

CREATE_NO_WINDOW = 0x08000000
SERVICE_NAME = "SiphonGe"
DATA_DIR = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "SiphonGe"
SOCK = DATA_DIR / "ipc" / "control.sock"


def _app_root() -> Path:
    import sys

    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def svc_exe() -> Path:
    """优先用本实例 bin 下的服务二进制；开发机回退到 monorepo 的 core\\bin。"""
    for p in (
        _app_root() / "bin" / "siphonge-svc.exe",
        _app_root().parent / "core" / "bin" / "siphonge-svc.exe",
    ):
        if p.exists():
            return p
    return _app_root() / "bin" / "siphonge-svc.exe"


def sock_path() -> Path:
    """新版本套接字在 ipc/ 子目录；旧服务仍用根目录，两处都认以免升级期断连。"""
    if SOCK.exists():
        return SOCK
    legacy = DATA_DIR / "control.sock"
    return legacy if legacy.exists() else SOCK


def installed() -> bool:
    """服务是否注册。socket 文件在不在不足以判断（服务停了文件也可能被清掉）。"""
    if SOCK.exists():
        return True
    try:
        proc = subprocess.run(
            ["sc", "query", SERVICE_NAME],
            capture_output=True, timeout=5, creationflags=CREATE_NO_WINDOW,
        )
    except Exception:
        return False
    return proc.returncode == 0


def _run(verb: str, timeout: float = 12.0) -> tuple[int, str]:
    exe = svc_exe()
    if not exe.exists():
        raise RuntimeError(f"缺少服务二进制：{exe}")
    proc = subprocess.run(
        [str(exe), "-ctl", verb],
        capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW,
    )
    out = (proc.stdout or b"").decode("utf-8", errors="replace").strip()
    err = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
    return proc.returncode, out or err


def _post(verb: str, timeout: float = 20.0) -> None:
    rc, text = _run(verb, timeout)
    if rc != 0:
        raise RuntimeError(text[:400] or f"-ctl {verb} 退出码 {rc}")


def status(timeout: float = 6.0) -> dict | None:
    """服务不在/套接字没了就返回 None，调用方据此回退到宿主直管模式。"""
    try:
        rc, text = _run("status", timeout)
        if rc != 0:
            return None
        return json.loads(text)
    except Exception:
        return None


def reachable() -> bool:
    return status() is not None


def proxy_enable() -> None:
    _post("proxy-on", 25)


def proxy_disable() -> None:
    _post("proxy-off", 25)


def core_restart() -> None:
    _post("restart", 40)


def core_tun(enable: bool) -> None:
    _post("tun-on" if enable else "tun-off", 20)


def tun_smoke(dry_run: bool = False, timeout: float = 150.0) -> dict | None:
    """跑一次 TUN 安全事务，返回事务报告（含逐步耗时与回滚结果）。

    服务端会在确认窗口内做真实出网探测，失败自动回滚；
    超时必须放宽到 150s，否则客户端先跑掉、服务端还在跑，会看到假失败。
    """
    rc, text = _run("tun-smoke-dry" if dry_run else "tun-smoke", timeout)
    try:
        return json.loads(text)
    except ValueError:
        return None if rc == 0 else {"result": "failed", "error": text[:400]}


def tun_report() -> dict | None:
    rc, text = _run("tun-report", 12)
    if rc != 0:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def apply_config(path: str, sha256: str = "", timeout: float = 200.0) -> dict | None:
    """发起一次配置事务：校验 → 备份 → 应用 → 热重载 → 真实出网验证 → 失败回滚。

    走 `-apply-config`，和 GUI 用的是同一套服务端事务，不存在"界面自己改文件"的旁路。
    """
    exe = svc_exe()
    if not exe.exists():
        raise RuntimeError(f"缺少服务二进制：{exe}")
    proc = subprocess.run(
        [str(exe), "-apply-config", str(path), "-apply-config-sha", sha256 or ""],
        capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW,
    )
    text = (proc.stdout or b"").decode("utf-8", errors="replace").strip()
    try:
        return json.loads(text)
    except ValueError:
        err = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
        return {"result": "failed", "error": (err or text)[:400]}


def config_last() -> dict | None:
    rc, text = _run("config-last", 12)
    if rc != 0:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def config_backups() -> list | None:
    rc, text = _run("config-backups", 12)
    if rc != 0:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def config_rollback(timeout: float = 200.0) -> dict | None:
    rc, text = _run("config-rollback", timeout)
    try:
        return json.loads(text)
    except ValueError:
        return None if rc == 0 else {"result": "failed", "error": text[:400]}


def diagnostics(path: str | None = None) -> dict | None:
    """DNS 引导依赖诊断（ERROR/WARNING/INFO）。

    不带 path 时诊断**当前活动配置**；带 path 时只允许诊断候选目录内的文件
    （服务端 validateCandidatePath 会拒绝目录外路径，Host 不做例外）。
    """
    verb = "config-diagnostics"
    if path:
        verb = f"config-diagnostics {path}"
        # -ctl 只收一个 argv 字符串：带空格路径用引号包住，交给 PowerShell 之外的进程解析不可靠，
        # 所以这里显式拒绝含空格的候选路径（候选文件名由 Host 生成，恒为安全字符）。
        if " " in path:
            raise RuntimeError("候选路径含空格，无法通过 -ctl 传递")
    rc, text = _run(verb, 15)
    if rc != 0:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def egress_check(timeout: float = 12.0) -> dict | None:
    """主动跑一次真实出口探测（服务端 5s 超时，客户端放宽到 12s）。

    返回 egress 报告：result / latency_ms / last_check_at / error。
    202 表示服务端已有探测在跑，返回的是 checking=true 的当前状态。
    """
    rc, text = _run("egress-check", timeout)
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def service_stop() -> None:
    _post("stop", 10)


def configs() -> dict | None:
    rc, text = _run("configs", 10)
    if rc != 0:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


_cache: dict = {"t": 0.0, "st": None}
CACHE_TTL = 4.0   # -ctl 会起一个进程（~50ms），2.5s 轮询没必要每次都拉


def status_cached(ttl: float = CACHE_TTL) -> dict | None:
    now = time.time()
    if now - float(_cache["t"]) < ttl:
        return _cache["st"]
    st = status()
    _cache["t"] = now
    _cache["st"] = st
    return st


def invalidate() -> None:
    _cache["t"] = 0.0
    _cache["st"] = None

