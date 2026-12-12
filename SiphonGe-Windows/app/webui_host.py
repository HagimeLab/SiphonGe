#!/usr/bin/env python3
"""SiphonGe 控制台宿主（零第三方依赖，托盘复用 .pylibs 里的 PyQt6）。

做四件事：

1. 把 app/webui/ 静态页在 127.0.0.1 上跑起来；
2. 把 /api/* 反向代理到内核控制面，并在服务端注入 Bearer secret
   （页面拿不到密钥，也不受 file:// 的 CORS 限制；流式接口原样透传）；
3. 暴露 /host/*：读取配置/内核 PID，以及用 UAC 启停内核；
4. 单实例 + 托盘：重复启动只会把已有窗口拉到前面。

用法：

    python app\\webui_host.py             # 托盘 + 打开控制台（Edge 应用窗口）
    python app\\webui_host.py --browser   # 用默认浏览器打开
    python app\\webui_host.py --no-tray   # 纯控制台模式（前台跑，Ctrl+C 退出）
    python app\\webui_host.py --no-open   # 只起服务
    python app\\webui_host.py --quit      # 让正在跑的实例退出

需要内核二进制在 bin\\siphonge-core.exe，配置在 bin\\config.yaml。
PyQt6 只从项目自带的 .pylibs 里取；取不到就自动降级成无托盘模式。
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import errno
import hmac
import http.client
import json
import mimetypes
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import uuid
import webbrowser
import winreg
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core_proc  # noqa: E402 - 进程身份校验与 webui_host 共用一份实现
import service_client as svc  # noqa: E402 - 服务态优先：连得上就交给 Service 管

# 打包后 __file__ 在 _MEIPASS 临时目录里，不能再用它推 BIN；资源与数据要分开定位：
#   APP_DIR = exe 所在目录（bin/、配置、备份，用户可改）
#   RES_DIR = 只读资源根（webui 静态文件）
if getattr(sys, "frozen", False):
    APP_DIR = Path(sys.executable).resolve().parent
    RES_DIR = Path(getattr(sys, "_MEIPASS", APP_DIR))
else:
    APP_DIR = Path(__file__).resolve().parent.parent
    RES_DIR = Path(__file__).resolve().parent

ROOT = APP_DIR
BIN = APP_DIR / "bin"
CONFIG = BIN / "config.yaml"
CORE_EXE = BIN / "siphonge-core.exe"
WEBUI = RES_DIR / "webui"
PYLIBS = APP_DIR / ".pylibs"

UI_HEADER = "X-Siphon-UI"
TOKEN_HEADER = "X-Siphon-Token"
TOKEN_PLACEHOLDER = "__SG_HOST_TOKEN__"
# 每次启动生成，只注入 index.html，不落盘。挡住本机其它进程调 /host/* 变更接口。
HOST_TOKEN = secrets.token_urlsafe(24)
CREATE_NO_WINDOW = 0x08000000
SW_HIDE = 0
MUTEX_NAME = "Local\\SiphonGeConsole"
ERROR_ALREADY_EXISTS = 183
TUN_STATE = BIN / "tun.state"


# ---------------- 调用者身份：TCP 连接 → 进程 PID → 令牌 SID ----------------
# 实例令牌只能证明"请求来自拿到 HTML 的那个 WebView"，证明不了"是谁在调"。
# 本机其它用户（或提权后的其它会话）同样能读 HTML、拿到令牌，所以变更类接口
# 再加一层：按真实 TCP 连接找到**客户端** PID，取该进程令牌的 SID 与会话号，
# 只接受"当前交互用户 / Administrators"且"与 Host 同一终端会话"的进程。
#   - 必须是客户端那一行（LocalPort=客户端端口, RemotePort=服务端口）；
#     服务端那行属主是 Host 自己，按它查等于放行所有人（已踩过）。
#   - 会话号必须一致：Service/Core 在 session 0，本地代理（如本产品自己的
#     17890 混合端口）也能替别的用户转发到 127.0.0.1，只有同一交互会话内的
#     进程才算"正在用这个窗口的人"。
# 这套判定不依赖请求头，伪造头绕不过去。

ALLOWED_SIDS_FALLBACK = ("S-1-5-32-544",)
_TCP_TABLE_OWNER_PID_ALL = 5
_ERROR_INSUFFICIENT_BUFFER = 122


class _MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", ctypes.c_ulong),
        ("dwLocalAddr", ctypes.c_ulong),
        ("dwLocalPort", ctypes.c_ulong),
        ("dwRemoteAddr", ctypes.c_ulong),
        ("dwRemotePort", ctypes.c_ulong),
        ("dwOwningPid", ctypes.c_ulong),
    ]


class _MIB_TCP6ROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", ctypes.c_ulong),
        ("dwLocalPort", ctypes.c_ulong),
        ("ucRemoteAddr", ctypes.c_ubyte * 16),
        ("dwRemoteScopeId", ctypes.c_ulong),
        ("dwRemotePort", ctypes.c_ulong),
        ("dwState", ctypes.c_ulong),
        ("dwOwningPid", ctypes.c_ulong),
    ]


MIB_TCP_STATE_ESTABLISHED = 5


def _tcp_owner_pid(client_addr: str, client_port: int, server_addr: str, server_port: int) -> int:
    """按完整四元组找这条连接的客户端属主 PID。

    方向很关键：TCP 表里同一条连接有两行（服务端一行、客户端一行）。服务端那行是
    (LocalPort=Host 端口, RemotePort=客户端端口)，属主是 Host 自己——按这个方向查
    永远查到 python.exe，等于把任何调用者都当成自己（已踩过）。这里只认
    (LocalAddr=客户端地址, LocalPort=客户端端口, RemoteAddr=Host 地址, RemotePort=Host 端口)
    且状态为 ESTABLISHED 的那一行；匹配不到唯一 PID 就返回 0（调用方按拒绝处理）。
    """
    if os.name != "nt":
        return 0
    try:
        iphlpapi = ctypes.WinDLL("iphlpapi.dll")
        for family in (2, 23):
            pid = _tcp_owner_pid_family(iphlpapi, family, client_addr, client_port, server_addr, server_port)
            if pid:
                return pid
        return 0
    except Exception:
        return 0


def _addr_bytes(addr: str, family: int) -> bytes:
    """把地址转成与 TCP 表可比对的原始字节；失败返回空 bytes。"""
    a = (addr or "").split("%", 1)[0]
    if not a:
        return b""
    try:
        if family == 2:
            return socket.inet_aton(a)
        return socket.inet_pton(socket.AF_INET6, a)
    except OSError:
        return b""


def _tcp_owner_pid_family(iphlpapi, family: int, client_addr: str, client_port: int,
                          server_addr: str, server_port: int) -> int:
    size = ctypes.c_ulong(0)
    iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, family,
                                 _TCP_TABLE_OWNER_PID_ALL, 0)
    if size.value <= 0:
        return 0
    buf = ctypes.create_string_buffer(size.value)
    rc = iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, family,
                                      _TCP_TABLE_OWNER_PID_ALL, 0)
    if rc != 0:
        return 0
    count = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ulong)).contents.value
    base = ctypes.addressof(buf) + ctypes.sizeof(ctypes.c_ulong)
    want_local = _addr_bytes(client_addr, family)
    want_remote = _addr_bytes(server_addr, family)
    if not want_local or not want_remote:
        return 0
    pids = set()
    if family == 2:
        rows = (_MIB_TCPROW_OWNER_PID * count).from_address(base)
        for r in rows:
            if _row_matches_v4(r, want_local, want_remote, client_port, server_port):
                pids.add(int(r.dwOwningPid))
    else:
        rows6 = (_MIB_TCP6ROW_OWNER_PID * count).from_address(base)
        for r in rows6:
            if _row_matches_v6(r, want_local, want_remote, client_port, server_port):
                pids.add(int(r.dwOwningPid))
    return select_owner_pid(pids)


def _row_matches_v4(row, want_local: bytes, want_remote: bytes,
                    client_port: int, server_port: int) -> bool:
    """IPv4 一行是否就是 (客户端地址/端口 → Host 地址/端口) 那条 ESTABLISHED 连接。

    抽成纯函数是为了能确定性测试：错地址、错端口、非 ESTABLISHED 都必须不匹配。
    """
    if int(row.dwState) != MIB_TCP_STATE_ESTABLISHED:
        return False
    if struct.pack("<L", row.dwLocalAddr) != want_local:
        return False
    if struct.pack("<L", row.dwRemoteAddr) != want_remote:
        return False
    return _port_host(row.dwLocalPort) == client_port and _port_host(row.dwRemotePort) == server_port


def _row_matches_v6(row, want_local: bytes, want_remote: bytes,
                    client_port: int, server_port: int) -> bool:
    """IPv6 版本；地址来自 ucLocalAddr/ucRemoteAddr，不做字节序转换。"""
    if int(row.dwState) != MIB_TCP_STATE_ESTABLISHED:
        return False
    if bytes(row.ucLocalAddr) != want_local or bytes(row.ucRemoteAddr) != want_remote:
        return False
    return _port_host(row.dwLocalPort) == client_port and _port_host(row.dwRemotePort) == server_port


def select_owner_pid(pids) -> int:
    """0 条 = 查不到；多条 = 端口/地址碰撞，宁可拒绝也不猜。"""
    uniq = {int(p) for p in pids if int(p) != 0}
    if len(uniq) != 1:
        return 0
    return uniq.pop()


def _session_of_pid(pid: int) -> int:
    """进程所在终端会话；拿不到返回 -1。"""
    if os.name != "nt" or pid <= 0:
        return -1
    try:
        sid = ctypes.c_ulong(0)
        if ctypes.WinDLL("kernel32").ProcessIdToSessionId(ctypes.c_ulong(pid), ctypes.byref(sid)):
            return int(sid.value)
    except Exception:
        pass
    return -1


def _port_host(n: int) -> int:
    """TCP 表里的端口是网络字节序（大端），拆出来还原成主机序。"""
    return ((n & 0xFF) << 8) | ((n >> 8) & 0xFF)


def _sid_of_pid(pid: int) -> str:
    """取进程令牌的 TokenUser SID 字符串；失败返回空串（调用方按拒绝处理）。"""
    if os.name != "nt" or pid <= 0:
        return ""
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    TOKEN_QUERY = 0x8
    TokenUser = 1
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = kernel.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return ""
    try:
        tok = ctypes.c_void_p()
        if not advapi.OpenProcessToken(ctypes.c_void_p(handle), TOKEN_QUERY, ctypes.byref(tok)):
            return ""
        try:
            need = ctypes.c_ulong(0)
            advapi.GetTokenInformation(tok, TokenUser, None, 0, ctypes.byref(need))
            if need.value <= 0:
                return ""
            buf = ctypes.create_string_buffer(need.value)
            if not advapi.GetTokenInformation(tok, TokenUser, buf, need.value, ctypes.byref(need)):
                return ""
            sid_ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p)).contents.value
            str_ptr = ctypes.c_wchar_p()
            if not advapi.ConvertSidToStringSidW(ctypes.c_void_p(sid_ptr), ctypes.byref(str_ptr)):
                return ""
            try:
                return str_ptr.value or ""
            finally:
                kernel.LocalFree(ctypes.c_void_p(ctypes.cast(str_ptr, ctypes.c_void_p).value))
        finally:
            kernel.CloseHandle(ctypes.c_void_p(tok.value))
    finally:
        kernel.CloseHandle(ctypes.c_void_p(handle))


def _own_sid() -> str:
    return _sid_of_pid(os.getpid())


# 环境变量只用于测试/诊断，正式运行不设置：设置后仅接受列出的 SID。
_SID_OVERRIDE = (os.environ.get("SIPHONGE_HOST_ALLOW_SID") or "").strip()


def _peer_debug(msg: str) -> None:
    """诊断开关（SIPHONGE_HOST_DEBUG=1）：把对端判定写进 %TEMP%\\host-peer.log。"""
    if not (os.environ.get("SIPHONGE_HOST_DEBUG") or "").strip():
        return
    try:
        d = Path(os.environ.get("TEMP") or tempfile.gettempdir())
        with open(d / "host-peer.log", "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    except Exception:
        pass


def _own_session() -> int:
    return _session_of_pid(os.getpid())


# 故障注入只用于测试"取不到身份时必须拒绝"，只会让判定更严格，不会放松：
#   SIPHONGE_HOST_FAULT=peer-pid,peer-sid,peer-session,own-session（逗号分隔，可组合）
_FAULTS = {x.strip() for x in (os.environ.get("SIPHONGE_HOST_FAULT") or "").split(",") if x.strip()}


def _fault(name: str) -> bool:
    return name in _FAULTS


def peer_decision(sid: str, peer_session: int, own_session: int, allowed: set) -> tuple[bool, str]:
    """纯判定：任何一项拿不到都必须拒绝（失败关闭）。"""
    if not sid:
        return False, "无法确定调用者 SID"
    if peer_session < 0:
        return False, "无法确定调用者会话"
    if own_session < 0:
        return False, "无法确定 Host 会话"
    if sid not in allowed:
        return False, "调用者 SID 不在允许列表"
    if peer_session != own_session:
        return False, f"会话 {peer_session} ≠ 当前会话 {own_session}"
    return True, ""


def caller_sid_allowed(client_addr: str, client_port: int, server_addr: str,
                       server_port: int) -> tuple[bool, str]:
    pid = 0 if _fault("peer-pid") else _tcp_owner_pid(client_addr, client_port, server_addr, server_port)
    sid = "" if (not pid or _fault("peer-sid")) else _sid_of_pid(pid)
    peer_sess = -1 if (not pid or _fault("peer-session")) else _session_of_pid(pid)
    own_sess = -1 if _fault("own-session") else _own_session()
    detail = f"pid={pid or '-'} sid={sid or '-'} session={peer_sess} own={own_sess}"

    allowed = set(ALLOWED_SIDS_FALLBACK)
    if _SID_OVERRIDE:
        allowed = {x.strip() for x in _SID_OVERRIDE.split(",") if x.strip()}
    else:
        me = _own_sid()
        if me:
            allowed.add(me)

    ok, why = peer_decision(sid, peer_sess, own_sess, allowed)
    _peer_debug(f"peer={client_addr}:{client_port}->{server_addr}:{server_port} {detail} allow={ok}"
                + ("" if ok else f" reason={why}") + f" allowset={sorted(allowed)}")
    if ok:
        return True, detail
    return False, detail + f" ({why})"


# ---------------- 配置读取（与 app/main.py 同口径，只认两行） ----------------

def read_api(cfg: Path) -> tuple[str, int, str]:
    host, port, secret = "127.0.0.1", 19190, ""
    if not cfg.exists():
        return host, port, secret
    for line in cfg.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if s.startswith("external-controller:"):
            value = s.split(":", 1)[1].strip().strip("'\"")
            m = re.match(r"^(.*):(\d+)$", value)
            if m:
                host = m.group(1).strip() or "127.0.0.1"
                port = int(m.group(2))
            elif value.isdigit():
                port = int(value)
        elif s.startswith("secret:"):
            secret = s.split(":", 1)[1].strip().strip("'\"")
    return host, port, secret


API_HOST, API_PORT, API_SECRET = read_api(CONFIG)
if API_HOST in ("", "*", "0.0.0.0", "::"):
    API_HOST = "127.0.0.1"   # 代理端永远打回环


def tun_settings(cfg: Path = CONFIG) -> dict:
    """从配置里取 tun 的 device/mtu/stack。界面写死 1500 而实际 1400 也是"不同步"。"""
    out = {"device": "", "mtu": 0, "stack": ""}
    try:
        lines = cfg.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return out
    inside = False
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0:
            inside = line.strip() == "tun:"
            continue
        if not inside:
            continue
        s = line.strip()
        for key in ("device", "mtu", "stack"):
            if s.startswith(key + ":"):
                value = s.split(":", 1)[1].strip().strip("'\"")
                out[key] = int(value) if key == "mtu" and value.isdigit() else value
    return out


# ---------------- 内核进程 ----------------

def core_pid() -> int:
    """只认"镜像完整路径 == 本实例 bin\\siphonge-core.exe"的进程。

    之前只看映像名，同机另一个 SiphonGe 的内核会被当成自己的：状态显示错、
    停止时还会把它一起杀掉。
    """
    return core_proc.first_pid(CORE_EXE)


class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("PageFaultCount", ctypes.c_uint32),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def proc_mem(pid: int) -> dict:
    """进程真实内存（任务管理器口径）。内核堆 inuse 只有 16-20MB，进程 WS 却有 110MB+，
    只报堆会让界面看起来"和系统对不上"。"""
    if not pid:
        return {}
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, int(pid))
    if not handle:
        return {}
    try:
        counters = _PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(counters)
        if not ctypes.windll.psapi.GetProcessMemoryInfo(
            ctypes.c_void_p(handle), ctypes.byref(counters), counters.cb
        ):
            return {}
        mb = 1048576.0
        return {
            "pid": int(pid),
            "ws": round(counters.WorkingSetSize / mb, 1),
            "priv": round(counters.PagefileUsage / mb, 1),
            "peak": round(counters.PeakWorkingSetSize / mb, 1),
        }
    finally:
        ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(handle))


_PID_CACHE: dict[str, float | int] = {"t": 0.0, "pid": 0}


def cached_core_pid(ttl: float = 15.0) -> int:
    """tasklist 每次都要起一个进程（~100ms），2 秒轮询一次会把界面 RTT 打成 160ms。
    这类查询允许 15 秒的陈旧度，启停内核时主动失效。"""
    now = time.time()
    if now - float(_PID_CACHE["t"]) < ttl:
        return int(_PID_CACHE["pid"])
    pid = core_pid()
    _PID_CACHE["t"] = now
    _PID_CACHE["pid"] = pid
    return pid


def invalidate_pid_cache() -> None:
    _PID_CACHE["t"] = 0.0
    _PID_CACHE["pid"] = 0


# ---------------- Windows Service ----------------
#
# 服务在，就由服务说了算：内核生命周期、系统代理、TUN 全走 IPC。
# 服务不在（或没装），退回旧的"宿主直管"路径，保证任何一台机器都还能用。

def service_installed() -> bool:
    try:
        proc = subprocess.run(
            ["sc", "query", svc.SERVICE_NAME],
            capture_output=True, timeout=5, creationflags=CREATE_NO_WINDOW,
        )
    except Exception:
        return False
    return proc.returncode == 0


def service_state() -> dict:
    st = svc.status_cached()
    return {
        "installed": service_installed(),
        "reachable": st is not None,
        "socket": str(svc.SOCK),
        "status": st,
    }


def api_alive(timeout: float = 1.2) -> bool:
    try:
        conn = http.client.HTTPConnection(API_HOST, API_PORT, timeout=timeout)
        headers = {}
        if API_SECRET:
            headers["Authorization"] = "Bearer " + API_SECRET
        conn.request("GET", "/version", headers=headers)
        ok = conn.getresponse().status == 200
        conn.close()
        return ok
    except Exception:
        return False


def _shell_runas(exe: str, params: str, cwd: str | None) -> int:
    # SW_HIDE：提权进程只做一件事就退出，弹黑框会让"点一下"变成"闪一下"
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, cwd, SW_HIDE)


# ---------------- 系统代理（HKCU + WinINet 刷新） ----------------
#
# 内核只在 siphonge-svc 里做了 sysproxy，核心二进制没有对外的开关；
# 宿主直接改自己的用户级 Internet Settings，等价于"设置 → 代理"，不需要管理员。

INTERNET_SETTINGS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
SYSPROXY_BAK = BIN / "sysproxy-state.json"
DEFAULT_DNS = [
    "dns:",
    "  enable: true",
    "  listen: 0.0.0.0:1053",
    "  enhanced-mode: redir-host",
    "  nameserver:",
    "    - udp://223.5.5.5",
    "    - udp://119.29.29.29",
    "  fallback:",
    "    - udp://1.1.1.1",
]
DEFAULT_BYPASS = (
    "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;"
    "172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;"
    "192.168.*;<local>"
)


def mixed_port() -> int:
    """运行时端口来自配置；端口热换绑后内核自己会把系统代理改到新端口。"""
    try:
        for line in CONFIG.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s.startswith("mixed-port:"):
                return int(s.split(":", 1)[1].strip())
    except Exception:
        pass
    return 7890


def _read_inet() -> dict:
    out = {"enabled": False, "server": "", "override": ""}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS) as k:
            out["enabled"] = bool(winreg.QueryValueEx(k, "ProxyEnable")[0])
            try:
                out["server"] = winreg.QueryValueEx(k, "ProxyServer")[0] or ""
            except FileNotFoundError:
                pass
            try:
                out["override"] = winreg.QueryValueEx(k, "ProxyOverride")[0] or ""
            except FileNotFoundError:
                pass
    except FileNotFoundError:
        pass
    return out


def _refresh_inet() -> None:
    try:
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(None, 39, None, 0)   # SETTINGS_CHANGED
        wininet.InternetSetOptionW(None, 37, None, 0)   # REFRESH
    except Exception:
        pass


def _write_inet(enabled: bool, server: str, override: str | None) -> None:
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1 if enabled else 0)
        if server:
            winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, server)
        if override is not None:
            winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ, override)
    _refresh_inet()


def sysproxy_state() -> dict:
    st = svc.status_cached()
    if st:
        sp = st.get("sysproxy") or {}
        core = st.get("core") or {}
        port = int(core.get("mixed_port") or 0) or mixed_port()
        return {
            "enabled": bool(sp.get("enable")),
            "server": sp.get("server") or "",
            "override": "",
            "port": port,
            "ours": bool(sp.get("ours")),
            "backup": True,
            "owner": "service",
        }
    cur = _read_inet()
    port = mixed_port()
    return {
        "enabled": cur["enabled"],
        "server": cur["server"],
        "override": cur["override"],
        "port": port,
        "ours": bool(cur["enabled"] and cur["server"] == f"127.0.0.1:{port}"),
        "backup": SYSPROXY_BAK.exists(),
        "owner": "host",
    }


def sysproxy_apply(port: int | None = None) -> dict:
    if svc.reachable():
        # 服务独占系统代理：宿主只转发，不自己写注册表（避免两个 owner 互相还原）
        svc.proxy_enable()
        return sysproxy_state()
    port = port or mixed_port()
    if not api_alive(1.5):
        raise RuntimeError("内核没在监听，先启动内核再开系统代理")
    cur = _read_inet()
    if not SYSPROXY_BAK.exists():
        # 只在第一次接管时留底，重复点击不会把"已被我们改过"的值当原值
        SYSPROXY_BAK.write_text(json.dumps(cur, ensure_ascii=False), encoding="utf-8")
    override = cur["override"] or DEFAULT_BYPASS
    _write_inet(True, f"127.0.0.1:{port}", override)
    return sysproxy_state()


def sysproxy_restore() -> dict:
    if svc.reachable():
        svc.proxy_disable()          # 由服务还原到它启动前的快照
        return sysproxy_state()
    if SYSPROXY_BAK.exists():
        try:
            bak = json.loads(SYSPROXY_BAK.read_text(encoding="utf-8"))
        except Exception:
            bak = {"enabled": False, "server": "", "override": ""}
        _write_inet(bool(bak.get("enabled")), bak.get("server") or "", bak.get("override") or "")
        try:
            SYSPROXY_BAK.unlink()
        except OSError:
            pass
    else:
        cur = _read_inet()
        _write_inet(False, cur["server"], cur["override"])
    return sysproxy_state()


def restore_sysproxy_on_exit() -> None:
    """只在"宿主自己接管过系统代理"时才还原。

    服务接管时（owner=service）宿主退出不能动代理：关窗口不等于停代理，
    这是 Alpha 1 的硬要求。
    """
    try:
        st = sysproxy_state()
        if st.get("ours") and st.get("owner") == "host":
            sysproxy_restore()
    except Exception:
        pass


# ---------------- 订阅导入 ----------------
#
# 内核没有"订阅写入"接口，但支持用整份 config.yaml 热重载（PUT /configs）。
# 导入流程：下载 → 拆块 → 保留本机监听/API/TUN/Sniffer，替换节点/分组/规则/DNS
# → 用内核自己的 -stats 编译校验 → 备份 → 覆盖配置 → 热重载（失败自动回滚）。

SUB_STATE = BIN / "subscription.json"
SUB_CANDIDATE = BIN / "config.import.yaml"
CONFIG_BACKUPS = BIN / "backups"
MAX_SUB_BYTES = 8 * 1024 * 1024
REMOTE_KEYS = {"proxies", "proxy-groups", "rules", "proxy-providers", "rule-providers"}
CONFIG_ORDER = [
    "mode", "log-level", "mixed-port", "socks-port", "allow-lan",
    "external-controller", "secret", "tcp-concurrent", "unified-delay", "ipv6",
    "dns", "tun", "sniffer", "proxies", "proxy-groups",
    "proxy-providers", "rule-providers", "rules",
]


def _split_blocks(text: str) -> dict[str, list[str]]:
    """按顶层 key 切 YAML（不解析语义，只认第 0 列的 `key:`）。"""
    blocks: dict[str, list[str]] = {}
    key = None
    buf: list[str] = []
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z0-9_.-]+):(\s|$)", line)
        if m and not line[:1].isspace():
            if key:
                blocks[key] = buf
            key = m.group(1)
            buf = [line]
        elif key:
            buf.append(line)
    if key:
        blocks[key] = buf
    return blocks


def _fetch_subscription(url: str) -> str:
    if not re.match(r"^https?://", url, re.I):
        raise RuntimeError("订阅地址必须是 http(s) 链接")
    # 优先用系统自带的 curl.exe：机场走 Cloudflare，Python 的 ssl 偶发 UNEXPECTED_EOF
    out_path = BIN / "subscription.download"
    try:
        proc = subprocess.run(
            ["curl.exe", "-sS", "-L", "--max-time", "25", "--max-filesize", str(MAX_SUB_BYTES),
             "-A", "clash-verge/v2.0 (SiphonGe)", "-o", str(out_path), url],
            capture_output=True, timeout=35, creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode != 0:
            err = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
            raise RuntimeError("下载失败：" + (err or f"curl 退出码 {proc.returncode}"))
        raw = out_path.read_bytes()
    except FileNotFoundError:
        req = urllib.request.Request(url, headers={"User-Agent": "clash-verge/v2.0 (SiphonGe)"})
        with urllib.request.urlopen(req, timeout=25) as resp:
            raw = resp.read(MAX_SUB_BYTES + 1)
    finally:
        try:
            out_path.unlink()
        except OSError:
            pass

    if len(raw) > MAX_SUB_BYTES:
        raise RuntimeError("订阅文件超过 8MB，已拒绝")
    text = raw.decode("utf-8-sig", errors="replace")
    if "proxies:" not in text:
        # 机场常见的 base64 节点列表
        compact = re.sub(r"\s+", "", text)
        try:
            text = base64.b64decode(compact, validate=True).decode("utf-8", errors="replace")
        except Exception:
            pass
    if "proxies:" not in text:
        raise RuntimeError("返回内容不是 Clash 配置（没有 proxies 段），可能是网页或错误页")
    return text


def _build_import_config(remote_text: str) -> str:
    local_text = CONFIG.read_text(encoding="utf-8", errors="replace")
    local = _split_blocks(local_text)
    remote = _split_blocks(remote_text)

    if "proxies" not in remote or len(remote["proxies"]) < 2:
        raise RuntimeError("订阅里没有可用节点")
    if "proxy-groups" not in remote:
        raise RuntimeError("订阅里没有 proxy-groups")

    # DNS 保留本机 redir-host 配置：这版内核在 TUN + fake-ip 下解析"代理服务器域名"会
    # 自己绕进 dns-hijack 死循环（proxy-server-nameserver 无应答 / invalid DNS response）。
    # 如果当前配置已经被上一次导入写成 fake-ip，就回到内置的 redir-host 基线。
    if any(re.match(r"^\s+enhanced-mode:\s*redir-host", ln) for ln in local.get("dns", [])):
        pass
    else:
        local["dns"] = list(DEFAULT_DNS)

    out: list[str] = [
        "# 由 SiphonGe 控制台导入生成：本机监听/API/TUN/Sniffer 保留，节点与规则来自订阅",
        "# 原配置在 bin/backups/ 下有备份，改参数请直接编辑本文件或重新导入",
    ]
    for key in CONFIG_ORDER:
        if key in REMOTE_KEYS and key in remote:
            block = remote[key]
        elif key in local:
            block = local[key]
        elif key == "tcp-concurrent" or key == "unified-delay":
            block = [f"{key}: true"]
        else:
            continue
        if key in ("proxies", "proxy-groups", "rules", "dns", "proxy-providers", "rule-providers"):
            out.append("")
        out.extend(block)
    return "\n".join(out).rstrip() + "\n"


def _validate_config(path: Path) -> tuple[bool, str, int]:
    """用内核自己的解析器做一次 dry-run（-stats 不建网卡、不占端口）。"""
    try:
        proc = subprocess.run(
            [str(CORE_EXE), "-f", str(path), "-stats"],
            cwd=str(BIN), capture_output=True, timeout=40, creationflags=CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        return False, "内核校验超时（40s）", 0
    out = (proc.stdout or b"").decode("utf-8", errors="replace")
    err = (proc.stderr or b"").decode("utf-8", errors="replace")
    text = (out + "\n" + err).strip()
    m = re.search(r"节点\s+(\d+)", text)
    nodes = int(m.group(1)) if m else 0
    if proc.returncode != 0 or nodes <= 0:
        first = next((ln for ln in text.splitlines() if ln.strip()), "未知错误")
        return False, first[:300], nodes
    return True, text.splitlines()[0][:300] if text else "ok", nodes


def _api_json(method: str, path: str, payload: dict | None = None, timeout: float = 15):
    headers = {"Content-Type": "application/json"}
    if API_SECRET:
        headers["Authorization"] = "Bearer " + API_SECRET
    body = None if payload is None else json.dumps(payload).encode()
    conn = http.client.HTTPConnection(API_HOST, API_PORT, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        status = resp.status
    finally:
        conn.close()
    data = None
    if raw:
        try:
            data = json.loads(raw.decode())
        except Exception:
            data = None
    return status, data


def _kernel_reload() -> None:
    """PUT /configs 让内核按当前路径重新读配置（不重启进程，TUN 不断）。"""
    status, _ = _api_json("PUT", "/configs", {})
    if status not in (200, 204):
        raise RuntimeError(f"内核热重载返回 HTTP {status}")


def _snapshot_config() -> Path:
    CONFIG_BACKUPS.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dst = CONFIG_BACKUPS / f"config-{stamp}.yaml"
    shutil.copy2(CONFIG, dst)
    olds = sorted(CONFIG_BACKUPS.glob("config-*.yaml"))
    for old in olds[:-10]:
        try:
            old.unlink()
        except OSError:
            pass
    return dst


def subscription_state() -> dict:
    if SUB_STATE.exists():
        try:
            data = json.loads(SUB_STATE.read_text(encoding="utf-8"))
            data["configured"] = True
            return data
        except Exception:
            pass
    return {"configured": False, "url": "", "importedAt": "", "nodes": 0}


def import_subscription(url: str) -> dict:
    url = (url or "").strip()
    if not url:
        state = subscription_state()
        url = state.get("url") or ""
    if not url:
        raise RuntimeError("请填写订阅链接")

    # 下载时把内核切到 direct：否则 TUN 会把机场域名也按规则送进"可能已经挂掉"的节点，
    # 导致连订阅本身都下不下来。拿完立刻切回去。
    restore_mode = None
    if core_pid() > 0 and api_alive(1.5):
        _, cfg = _api_json("GET", "/configs", timeout=5)
        if cfg and cfg.get("mode") in ("rule", "global"):
            status, _ = _api_json("PATCH", "/configs", {"mode": "direct"}, timeout=5)
            if status in (200, 204):
                restore_mode = cfg["mode"]
                time.sleep(0.4)
    try:
        remote_text = _fetch_subscription(url)
    finally:
        if restore_mode:
            _api_json("PATCH", "/configs", {"mode": restore_mode}, timeout=5)
    merged = _build_import_config(remote_text)
    SUB_CANDIDATE.write_text(merged, encoding="utf-8")

    ok, message, nodes = _validate_config(SUB_CANDIDATE)
    if not ok:
        try:
            SUB_CANDIDATE.unlink()
        except OSError:
            pass
        raise RuntimeError("配置校验失败：" + message)

    backup = _snapshot_config()
    shutil.copy2(SUB_CANDIDATE, CONFIG)
    try:
        SUB_CANDIDATE.unlink()
    except OSError:
        pass

    # 内核在跑就热重载；失败则回滚配置并恢复旧配置
    reloaded = False
    if core_pid() > 0 and api_alive(2.0):
        try:
            _kernel_reload()
            reloaded = True
        except Exception as e:
            shutil.copy2(backup, CONFIG)
            try:
                _kernel_reload()
            except Exception:
                pass
            raise RuntimeError(f"热重载失败，已回滚到导入前的配置：{e}")

    result = {
        "ok": True,
        "url": url,
        "importedAt": time.strftime("%Y-%m-%d %H:%M:%S"),
        "nodes": nodes,
        "backup": str(backup),
        "reloaded": reloaded,
        "message": message,
    }
    SUB_STATE.write_text(json.dumps({k: result[k] for k in ("url", "importedAt", "nodes")},
                                    ensure_ascii=False, indent=2), encoding="utf-8")
    return result



def start_core() -> int:
    if service_installed():
        # 有服务就交给 SCM：服务自己拉内核、自己设系统代理，宿主不再用 UAC 直启
        rc = _shell_runas("sc.exe", f"start {svc.SERVICE_NAME}", None)
        if rc <= 32:
            raise RuntimeError(f"启动服务失败（ShellExecuteW={rc}），UAC 可能被拒绝")
        deadline = time.time() + 45
        while time.time() < deadline:
            st = svc.status()
            if st:
                core = st.get("core") or {}
                if core.get("reachable"):
                    invalidate_pid_cache()
                    svc.invalidate()
                    return int(core.get("pid") or 0)
            time.sleep(0.5)
        raise RuntimeError("服务 45 秒内没有把内核拉起来，看 %ProgramData%\\SiphonGe\\siphonge-svc.log")
    if not CORE_EXE.exists():
        raise RuntimeError(f"缺少内核二进制：{CORE_EXE}")
    if not CONFIG.exists():
        raise RuntimeError(f"缺少配置：{CONFIG}")
    # -tun-state 让 TUN 的起停状态落盘：在界面关掉 WinTun 后，下次启动不会被 -tun 强行打开
    params = f'-f "{CONFIG}" -tun -tun-log -tun-state "{TUN_STATE}" -api 127.0.0.1:{API_PORT}'
    rc = _shell_runas(str(CORE_EXE), params, str(CORE_EXE.parent))
    if rc <= 32:
        raise RuntimeError(f"提权启动失败（ShellExecuteW={rc}），UAC 可能被拒绝")
    invalidate_pid_cache()
    deadline = time.time() + 25
    while time.time() < deadline:
        if api_alive():
            return core_pid()
        time.sleep(0.4)
    raise RuntimeError(
        "内核 25 秒内没有就绪：常见原因是 UAC 被拒绝、端口被占用，或 bin\\wintun.dll 缺失"
    )


def stop_core() -> None:
    if svc.reachable():
        # 服务停 = 内核停 + 系统代理还原；顺序由服务内部的 shutdown 保证
        try:
            svc.service_stop()
        except Exception as e:
            raise RuntimeError(f"停止服务失败：{e}") from e
        deadline = time.time() + 20
        while time.time() < deadline:
            if not svc.reachable():
                invalidate_pid_cache()
                return
            time.sleep(0.4)
        raise RuntimeError("服务 20 秒内没有停下，检查 siphonge-svc.log")
    # 先把系统代理摘掉，避免内核停了以后浏览器还在往死端口打
    restore_sysproxy_on_exit()
    pid = core_pid()
    if not pid:
        invalidate_pid_cache()
        return
    try:
        core_proc.stop(pid)          # 已校验镜像路径，只杀这一个 PID
    except Exception as e:
        raise RuntimeError(f"提权停止失败：{e}") from e
    invalidate_pid_cache()
    deadline = time.time() + 10
    while time.time() < deadline:
        if not core_proc.image_path(pid):
            return
        time.sleep(0.25)
    raise RuntimeError(f"PID {pid} 在 10 秒内没有退出")


# ---------------- 配置事务（桌面接入） ----------------
#
# 边界（与 Go 服务端 config_candidate.go 对齐）：
#   1. Host 只做"选文件 → 暂存候选 → 展示"，候选一律写进 Service 公布的 candidates 目录；
#   2. 校验、备份、应用、热重载、出网验证、失败回滚全部由 Service 完成，Host 不写活动配置；
#   3. 候选路径由 Service 再校验一次（目录内外、reparse point、大小、扩展名），Host 的检查只为早失败；
#   4. 旧 import_subscription() 的"覆盖 CONFIG + 自备份 + PUT /configs"仅供订阅 URL 导入，
#      新的 YAML 导入不得调用它。

CANDIDATE_MAX_BYTES = 8 * 1024 * 1024
_cfg_busy = threading.Lock()


def config_paths() -> dict:
    """候选/配置/last-good/备份目录以 Service 的 /status.paths 为准。"""
    st = svc.status_cached(ttl=30) or {}
    return st.get("paths") or {}


def candidates_dir() -> Path:
    p = config_paths().get("candidates")
    if p:
        return Path(p)
    return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "SiphonGe" / "candidates"


def _sha256(b: bytes) -> str:
    import hashlib

    return hashlib.sha256(b).hexdigest()


def _safe_candidate_name(name: str) -> str:
    base = os.path.basename(str(name or "")).strip() or "candidate.yaml"
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", base).strip("-.") or "candidate"
    if not base.lower().endswith((".yaml", ".yml")):
        base += ".yaml"
    return base[:80]


def stage_candidate(name: str, content: bytes) -> dict:
    """把候选 YAML 写进 candidates 目录并立刻做一次诊断。"""
    if not content:
        raise RuntimeError("候选配置为空")
    if len(content) > CANDIDATE_MAX_BYTES:
        raise RuntimeError(f"候选配置过大（{len(content)} 字节，上限 {CANDIDATE_MAX_BYTES}）")
    d = candidates_dir()
    try:
        d.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        raise RuntimeError(f"候选目录不可用（{d}）：{e}") from e
    # 文件名用 UUID：秒级时间戳会在并发导入时撞名，os.replace 会把别人的候选直接覆盖掉。
    target = d / f"{uuid.uuid4().hex}-{_safe_candidate_name(name)}"
    if target.exists():
        raise RuntimeError(f"候选文件名冲突：{target.name}")
    tmp = target.with_suffix(target.suffix + ".part")
    try:
        tmp.write_bytes(content)
        os.replace(tmp, target)
    except Exception as e:
        try:
            tmp.unlink(missing_ok=True)
        except Exception:
            pass
        raise RuntimeError(f"写入候选失败（候选目录需可写）：{e}") from e

    diag = svc.diagnostics(str(target))
    out = {
        "name": target.name,
        "path": str(target),
        "bytes": len(content),
        "sha256": _sha256(content),
        "diagnostics": diag,
        "diagnostics_error": "" if diag is not None else "诊断接口没有返回可解析结果",
    }
    if diag is None:
        out["diagnostics_error"] = "服务未运行或诊断接口不可用，暂不能判断该配置是否能应用"
    return out


def config_state() -> dict:
    """配置事务面板的只读快照：全部来自 Service，Host 不自己拼事实。"""
    st = svc.status_cached(ttl=2) or {}
    rec = st.get("recovery") or {}
    paths = st.get("paths") or {}
    last_good = paths.get("last_good") or ""
    lg: dict = {"path": last_good, "exists": False}
    if last_good:
        try:
            p = Path(last_good)
            if p.is_file():
                s = p.stat()
                lg.update({"exists": True, "bytes": s.st_size,
                           "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(s.st_mtime))})
        except Exception:
            pass
    return {
        "service_up": bool(st),
        "recovery": {"blocked": bool(rec.get("blocked")), "reason": rec.get("reason") or ""},
        "paths": paths,
        "last_tx": svc.config_last(),
        "backups": svc.config_backups() or [],
        "last_good": lg,
        "busy": _cfg_busy.locked(),
    }


def config_apply(path: str, verify_seconds: int = 15, dry_run: bool = False, sha256: str = "") -> tuple[int, dict]:
    """发起一次配置事务。所有拒绝原因都带具体字段，UI 直接展示，不猜。"""
    if not svc.reachable():
        return 409, {"result": "unreachable", "error": "服务未运行，配置事务只能由 Service 执行"}
    st = svc.status() or {}
    rec = st.get("recovery") or {}
    if rec.get("blocked"):
        return 409, {"result": "blocked",
                     "error": rec.get("reason") or "配置恢复受阻，需先人工处理事务日志"}
    cand_dir = Path((st.get("paths") or {}).get("candidates") or candidates_dir())
    try:
        target = Path(path).resolve()
        cand_root = cand_dir.resolve()
        if cand_root not in target.parents:
            return 400, {"result": "rejected", "error": f"候选配置必须在 {cand_root} 内"}
        if target.suffix.lower() not in (".yaml", ".yml"):
            return 400, {"result": "rejected", "error": "候选配置必须是 .yaml/.yml"}
    except Exception as e:
        return 400, {"result": "rejected", "error": f"候选路径无效：{e}"}

    # 应用前的硬门槛：诊断必须拿得到，且不能是 ERROR。
    # 诊断由 Service 用内核解析器执行，Host 不自己猜。
    diag = svc.diagnostics(str(target))
    if diag is None:
        return 503, {"result": "diagnostics_unavailable",
                     "error": "配置诊断不可用（Service 未返回结果），禁止提交"}
    if str((diag or {}).get("level") or "").lower() == "error":
        return 422, {"result": "rejected", "error": "候选配置存在 ERROR，禁止提交",
                     "diagnostics": diag}

    # sha256 必填：它把"诊断时那份内容"和"事务实际执行的内容"绑在一起，不允许空值绕过。
    sha = (sha256 or "").strip().lower()
    if not sha:
        return 400, {"result": "rejected",
                     "error": "缺少候选 sha256：事务必须绑定诊断时的内容"}
    if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
        return 400, {"result": "rejected", "error": "候选 sha256 格式不合法"}

    if not _cfg_busy.acquire(blocking=False):
        return 409, {"result": "busy", "error": "已有一个配置事务在执行"}
    try:
        rep = svc.apply_config(str(target), sha256)
    finally:
        _cfg_busy.release()
    svc.invalidate()
    if rep is None:
        return 502, {"result": "failed", "error": "事务没有返回可解析结果"}
    rep = dict(rep)
    rep.setdefault("verify_seconds", int(verify_seconds))
    rep["dry_run"] = bool(dry_run)
    return 200, rep


def config_rollback() -> tuple[int, dict]:
    if not svc.reachable():
        return 409, {"result": "unreachable", "error": "服务未运行，回退只能由 Service 执行"}
    if not _cfg_busy.acquire(blocking=False):
        return 409, {"result": "busy", "error": "已有一个配置事务在执行"}
    try:
        rep = svc.config_rollback()
    finally:
        _cfg_busy.release()
    svc.invalidate()
    if rep is None:
        return 502, {"result": "failed", "error": "回退没有返回可解析结果"}
    return 200, rep


# ---------------- HTTP ----------------

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"   # 关闭 keep-alive：流式响应直接以连接结束为边界
    server_version = "SiphonGeConsole/1.0"

    # ---- 工具 ----

    def log_message(self, fmt, *args):  # 静音逐请求日志，避免刷屏
        return

    def _json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _trusted(self) -> bool:
        host = (self.headers.get("Host") or "").lower()
        if not (host.startswith("127.0.0.1") or host.startswith("localhost")):
            return False
        return self.headers.get(UI_HEADER) == "1"

    def _authorized(self) -> bool:
        """变更类接口必须带本次启动生成的实例令牌。

        仅靠 Host + 自定义头挡不住本机其它进程：它们可以直接构造请求。
        令牌只存在于内存与 index.html 的 meta 里，不落盘。
        """
        if not self._trusted():
            return False
        got = self.headers.get(TOKEN_HEADER) or ""
        return bool(got) and hmac.compare_digest(got, HOST_TOKEN)

    def _body(self) -> bytes | None:
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n > 0 else None

    # ---- 路由 ----

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def do_PUT(self):
        self._route("PUT")

    def do_PATCH(self):
        self._route("PATCH")

    def do_DELETE(self):
        self._route("DELETE")

    def _route(self, method: str):
        path = urllib.parse.urlsplit(self.path).path
        if path.startswith("/api/"):
            if not self._trusted():
                return self._json(403, {"message": "缺少本地 UI 标头"})
            return self._proxy(method)
        if path.startswith("/host/"):
            if not self._trusted():
                return self._json(403, {"message": "缺少本地 UI 标头"})
            # GET 是只读状态；任何会改系统/进程的请求都要实例令牌
            if method != "GET" and not self._authorized():
                return self._json(403, {"message": "缺少实例令牌（只允许当前控制台窗口操作）"})
            # 再按真实 TCP 连接校验调用者令牌 SID：令牌可被本机其他用户读到，SID 不会说谎。
            if method != "GET":
                ok, detail = caller_sid_allowed(self.client_address[0], self.client_address[1],
                                                self.server.server_address[0], self.server.server_address[1])
                if not ok:
                    return self._json(403, {"message": "调用者身份不被允许", "detail": detail})
            return self._host(method, path)
        if method != "GET":
            return self._json(405, {"message": "method not allowed"})
        return self._static(path)

    # ---- 静态 ----

    def _static(self, path: str):
        # urlsplit 不解码，这里先解码再做边界判断：/..%2f 和 /../ 必须走同一套校验
        rel = urllib.parse.unquote(path).lstrip("/") or "index.html"
        root = WEBUI.resolve()
        target = (root / rel).resolve()
        # 之前的 str.startswith 会把 app/webui_host.py 当成"在 app/webui 里"（同前缀）
        if target != root and root not in target.parents:
            return self._json(403, {"message": "forbidden"})
        if not target.is_file():
            return self._json(404, {"message": "not found"})
        ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"
        data = target.read_bytes()
        if target.name == "index.html":
            # 实例令牌只在内存里，页面从 meta 读，别处拿不到
            data = data.replace(TOKEN_PLACEHOLDER.encode(), HOST_TOKEN.encode())
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    # ---- 内核反向代理（流式透传） ----

    def _proxy(self, method: str):
        target = self.path[4:] or "/"
        if not target.startswith("/"):
            target = "/" + target
        body = self._body()
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = self.headers.get("Content-Type") or "application/json"
        if API_SECRET:
            headers["Authorization"] = "Bearer " + API_SECRET

        conn = http.client.HTTPConnection(API_HOST, API_PORT, timeout=120)
        try:
            conn.request(method, target, body=body, headers=headers)
            resp = conn.getresponse()
        except OSError as e:
            conn.close()
            return self._json(502, {"message": f"内核未运行或不可达（{API_HOST}:{API_PORT}）：{e}"})

        self.send_response(resp.status)
        self.send_header("Content-Type", resp.getheader("Content-Type") or "application/json")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            while True:
                # read1 才会"有多少先给多少"；read(n) 会等满 n 字节，流式接口会一直卡住
                chunk = resp.read1(4096)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            # 界面刷新/切页会主动断掉长轮询（traffic/logs），这是正常现象：
            # 之前只吞了 BrokenPipe/Reset，Windows 的 10053 会刷满 traceback 并拖慢日志
            pass
        finally:
            conn.close()

    # ---- 宿主能力 ----

    def _host(self, method: str, path: str):
        if path == "/host/ping" and method == "GET":
            return self._json(200, {"app": "siphon-console", "pid": os.getpid()})

        if path == "/host/info" and method == "GET":
            return self._json(200, {
                "version": "v1.19.0-SiphonGe",
                "configName": CONFIG.name,
                "configPath": str(CONFIG),
                "kernelPath": str(CORE_EXE),
                "apiAddr": f"{API_HOST}:{API_PORT}",
                "secretSet": bool(API_SECRET),
                "corePid": core_pid(),
                "python": sys.version.split()[0],
                "tun": tun_settings(),
                "service": {"installed": service_installed(), "reachable": svc.reachable(),
                            "socket": str(svc.SOCK)},
            })

        if path == "/host/status" and method == "GET":
            st = svc.status_cached()
            if st:
                core = st.get("core") or {}
                return self._json(200, {
                    "running": bool(core.get("running")),
                    "pid": int(core.get("pid") or 0),
                    "apiAlive": bool(core.get("reachable")),
                    "service": {
                        "reachable": True,
                        "mode": (st.get("service") or {}).get("mode"),
                        "mixedPort": core.get("mixed_port"),
                        "tun": bool(core.get("tun")),
                    },
                    # 原样透出服务的八态与出口缓存：UI 不得把 proxy_path_ready 当"网络正常"
                    "readiness": st.get("readiness") or {},
                    "egress": st.get("egress") or {},
                })
            pid = core_pid()
            return self._json(200, {
                "running": pid > 0, "pid": pid, "apiAlive": api_alive(0.6),
                "service": {"reachable": False, "installed": service_installed()},
                "readiness": {}, "egress": {},
            })

        if path == "/host/egress" and method == "POST":
            if not svc.reachable():
                return self._json(409, {"message": "服务未运行，无法做真实出口探测"})
            rep = svc.egress_check()
            if rep is None:
                return self._json(502, {"message": "出口探测没有返回可解析结果"})
            svc.invalidate()  # 下一次 /host/status 立刻反映这次检测
            return self._json(200, rep)

        if path == "/host/service" and method == "GET":
            return self._json(200, service_state())

        if path == "/host/service/tun" and method == "POST":
            try:
                raw = self._body()
                body = json.loads(raw.decode() or "{}") if raw else {}
                if not svc.reachable():
                    return self._json(409, {"message": "服务未运行，TUN 由宿主的 -tun 启动参数决定"})
                svc.core_tun(bool(body.get("enable")))
                return self._json(200, {"ok": True, "tun": bool(body.get("enable"))})
            except Exception as e:
                return self._json(500, {"message": str(e)})

        if path == "/host/metrics" and method == "GET":
            pid = cached_core_pid()
            return self._json(200, {
                "core": proc_mem(pid),
                "host": proc_mem(os.getpid()),
                "ts": int(time.time() * 1000),
            })

        if path == "/host/sysproxy" and method == "GET":
            return self._json(200, sysproxy_state())

        if path == "/host/sysproxy" and method == "POST":
            try:
                raw = self._body()
                body = json.loads(raw.decode() or "{}") if raw else {}
            except Exception:
                body = {}
            try:
                if body.get("enable"):
                    return self._json(200, sysproxy_apply(int(body.get("port") or 0) or None))
                return self._json(200, sysproxy_restore())
            except Exception as e:
                return self._json(500, {"message": str(e)})

        if path == "/host/subscription" and method == "GET":
            return self._json(200, subscription_state())

        if path == "/host/subscription/import" and method == "POST":
            try:
                raw = self._body()
                body = json.loads(raw.decode() or "{}") if raw else {}
            except Exception:
                body = {}
            try:
                return self._json(200, import_subscription(str(body.get("url") or "")))
            except Exception as e:
                return self._json(500, {"message": str(e)})

        if path == "/host/kernel/start" and method == "POST":
            try:
                return self._json(200, {"running": True, "pid": start_core()})
            except Exception as e:
                return self._json(500, {"message": str(e)})

        if path == "/host/kernel/stop" and method == "POST":
            try:
                stop_core()
                return self._json(200, {"running": False, "pid": 0})
            except Exception as e:
                return self._json(500, {"message": str(e)})

        if path == "/host/kernel/restart" and method == "POST":
            try:
                if svc.reachable():
                    svc.core_restart()
                    st = svc.status() or {}
                    core = st.get("core") or {}
                    return self._json(200, {"running": bool(core.get("reachable")),
                                            "pid": int(core.get("pid") or 0)})
                if core_pid():
                    stop_core()
                pid = start_core()
                return self._json(200, {"running": pid > 0, "pid": pid})
            except Exception as e:
                return self._json(500, {"message": str(e)})

        # ---- 配置事务：Service 是唯一执行者，Host 只暂存候选与转发 ----
        if path == "/host/config/state" and method == "GET":
            return self._json(200, config_state())

        if path == "/host/config/stage" and method == "POST":
            try:
                raw = self._body()
                body = json.loads(raw.decode() or "{}") if raw else {}
            except Exception:
                return self._json(400, {"message": "请求体必须是 JSON"})
            try:
                content = body.get("content_b64")
                if content:
                    import base64 as _b64

                    data = _b64.b64decode(str(content), validate=True)
                else:
                    data = str(body.get("content") or "").encode("utf-8")
                return self._json(200, stage_candidate(str(body.get("name") or ""), data))
            except Exception as e:
                return self._json(400, {"message": str(e)})

        if path == "/host/config/apply" and method == "POST":
            try:
                raw = self._body()
                body = json.loads(raw.decode() or "{}") if raw else {}
            except Exception:
                return self._json(400, {"message": "请求体必须是 JSON"})
            code, rep = config_apply(
                str(body.get("path") or ""),
                int(body.get("verify_seconds") or 15),
                bool(body.get("dry_run")),
                str(body.get("sha256") or ""),
            )
            return self._json(code, rep)

        if path == "/host/config/rollback" and method == "POST":
            code, rep = config_rollback()
            return self._json(code, rep)

        if path == "/host/quit" and method == "POST":
            self._json(200, {"ok": True})

            def bye():
                time.sleep(0.3)
                restore_sysproxy_on_exit()
                os._exit(0)

            threading.Thread(target=bye, daemon=True).start()
            return

        return self._json(404, {"message": "unknown host endpoint"})


# ---------------- 单实例 ----------------

_mutex_handle = None


def claim_single_instance() -> bool:
    """拿命名互斥量；返回 True 表示自己是第一个实例。"""
    global _mutex_handle
    try:
        handle = ctypes.windll.kernel32.CreateMutexW(None, False, MUTEX_NAME)
        if not handle:
            return True
        if ctypes.windll.kernel32.GetLastError() == ERROR_ALREADY_EXISTS:
            return False
        _mutex_handle = handle
        return True
    except Exception:
        return True


def console_url(port: int) -> str:
    return f"http://127.0.0.1:{port}/"


def instance_alive(port: int) -> bool:
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.0)
        conn.request("GET", "/host/ping", headers={UI_HEADER: "1"})
        ok = conn.getresponse().status == 200
        conn.close()
        return ok
    except Exception:
        return False


# ---------------- 启动 ----------------

def find_edge() -> str | None:
    for p in (
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ):
        if Path(p).exists():
            return p
    return None


def open_console(url: str, prefer_browser: bool) -> None:
    if not prefer_browser:
        edge = find_edge()
        if edge:
            subprocess.Popen([edge, f"--app={url}", "--window-size=1320,880"])
            return
    webbrowser.open(url)


class QuietServer(ThreadingHTTPServer):
    """界面刷新会不断断开长轮询，默认实现会把整段 traceback 打到控制台。

    这些断连不是错误（WinError 10053/10054 属正常收尾），长跑时刷屏既占磁盘
    也让真正的异常淹没在噪声里，所以这里只记一行摘要。
    """

    daemon_threads = True

    def handle_error(self, request, client_address):  # noqa: D401 - 覆盖标准钩子
        import sys as _sys

        exc = _sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


def make_server(port: int) -> ThreadingHTTPServer:
    srv = QuietServer(("127.0.0.1", port), Handler)
    srv.daemon_threads = True
    return srv


def load_qt():
    """托盘依赖 .pylibs 里的 PyQt6；没有就返回 None，不阻断控制台。"""
    if PYLIBS.is_dir() and str(PYLIBS) not in sys.path:
        sys.path.insert(0, str(PYLIBS))
    try:
        from PyQt6.QtCore import Qt, QTimer
        from PyQt6.QtGui import QAction, QColor, QFont, QIcon, QPainter, QPen, QPixmap
        from PyQt6.QtWidgets import QApplication, QMenu, QSystemTrayIcon
    except Exception:
        return None
    return {
        "Qt": Qt, "QTimer": QTimer, "QAction": QAction, "QColor": QColor,
        "QFont": QFont, "QIcon": QIcon, "QPainter": QPainter, "QPen": QPen,
        "QPixmap": QPixmap, "QApplication": QApplication, "QMenu": QMenu,
        "QSystemTrayIcon": QSystemTrayIcon,
    }


def build_icon(qt) -> "QIcon":
    pm = qt["QPixmap"](64, 64)
    pm.fill(qt["QColor"](0, 0, 0, 0))
    p = qt["QPainter"](pm)
    p.setRenderHint(qt["QPainter"].RenderHint.Antialiasing)
    p.setBrush(qt["QColor"]("#0B0B0B"))
    p.setPen(qt["QPen"](qt["QColor"]("#3F3F46"), 3))
    p.drawRoundedRect(3, 3, 58, 58, 18, 18)
    p.setPen(qt["QColor"]("#FFFFFF"))
    f = qt["QFont"]("Consolas", 30)
    f.setBold(True)
    p.setFont(f)
    p.drawText(pm.rect(), 0x84, "S")   # AlignCenter
    p.end()
    return qt["QIcon"](pm)


def load_weben():
    """原生窗口用的 QtWebEngine（Chromium）。缺了不影响控制台，只是退回 Edge 窗口。"""
    try:
        from PyQt6.QtCore import QUrl
        from PyQt6.QtWebEngineWidgets import QWebEngineView
    except Exception as e:
        print(f"  window : QtWebEngine 不可用，降级 Edge 窗口（{e}）")
        return None
    return {"QUrl": QUrl, "QWebEngineView": QWebEngineView}


def run_tray(qt, srv: ThreadingHTTPServer, url: str, args) -> int:
    # QtWebEngine 要求共享 OpenGL 上下文，必须在 QApplication 之前设置
    qt["QApplication"].setAttribute(qt["Qt"].ApplicationAttribute.AA_ShareOpenGLContexts, True)
    app = qt["QApplication"](sys.argv[:1])
    app.setQuitOnLastWindowClosed(False)

    tray = qt["QSystemTrayIcon"](build_icon(qt), app)
    tray.setToolTip("SiphonGe 控制台")

    menu = qt["QMenu"]()
    act_open = qt["QAction"]("打开控制台", menu)
    act_start = qt["QAction"]("启动内核", menu)
    act_stop = qt["QAction"]("停止内核", menu)
    act_restart = qt["QAction"]("重启内核", menu)
    act_quit = qt["QAction"]("退出（不停内核）", menu)
    for a in (act_open, act_start, act_stop, act_restart):
        menu.addAction(a)
    menu.addSeparator()
    menu.addAction(act_quit)

    win = None
    web = None if getattr(args, "edge_app", False) else load_weben()
    if web is not None:
        from PyQt6.QtWidgets import QMainWindow

        class ConsoleWindow(QMainWindow):
            """关窗 = 收进托盘，代理不受影响（Alpha 1 的硬要求）。"""

            def closeEvent(self, event):
                event.ignore()
                self.hide()
                tray.showMessage(
                    "SiphonGe", "已收进托盘，代理继续运行",
                    qt["QSystemTrayIcon"].MessageIcon.Information, 4000,
                )

        win = ConsoleWindow()
        win.setWindowTitle("SiphonGe")
        win.resize(1320, 880)
        win.setCentralWidget(web["QWebEngineView"](win))
        win.centralWidget().load(web["QUrl"](url))

    def show_win():
        if win is not None:
            win.showNormal()
            win.raise_()
            win.activateWindow()
            return
        open_console(url, args.browser)

    def run_bg(fn, ok_msg, err_title):
        def job():
            try:
                fn()
                tray.showMessage("SiphonGe", ok_msg, qt["QSystemTrayIcon"].MessageIcon.Information, 4000)
            except Exception as e:
                tray.showMessage("SiphonGe", str(e), qt["QSystemTrayIcon"].MessageIcon.Warning, 6000)
        threading.Thread(target=job, daemon=True).start()

    act_open.triggered.connect(show_win)
    act_start.triggered.connect(lambda: run_bg(start_core, "内核已启动", "启动失败"))
    act_stop.triggered.connect(lambda: run_bg(stop_core, "内核已停止", "停止失败"))
    act_restart.triggered.connect(lambda: run_bg(lambda: (core_pid() and stop_core(), start_core()), "内核已重启", "重启失败"))
    act_quit.triggered.connect(app.quit)

    tray.setContextMenu(menu)
    tray.activated.connect(lambda reason: reason == qt["QSystemTrayIcon"].ActivationReason.Trigger and show_win())
    tray.show()

    if not args.no_open:
        qt["QTimer"].singleShot(600, show_win)

    # 可选的自检：加载完成后把窗口内容存成 PNG 再退出（不参与产品流程）
    if getattr(args, "shot", ""):
        view = win.centralWidget() if win is not None else None

        def grab():
            try:
                if win is not None:
                    win.grab().save(args.shot)
                    print(f"  shot   : {args.shot}")
            finally:
                app.quit()

        if view is not None:
            view.loadFinished.connect(lambda ok: qt["QTimer"].singleShot(4000, grab))
        else:
            qt["QTimer"].singleShot(6000, grab)

    # 内核状态进托盘提示，不用打开窗口也知道在不在跑
    def refresh_tip():
        pid = core_pid()
        tray.setToolTip(f"SiphonGe 控制台\n内核：{'运行中 pid=%d' % pid if pid else '未运行'}")

    timer = qt["QTimer"]()
    timer.timeout.connect(refresh_tip)
    timer.start(5000)
    refresh_tip()

    rc = app.exec()
    srv.shutdown()
    return rc


def _ensure_std_streams() -> None:
    """pythonw 下 sys.stdout 是 None，任何 print 都会抛 AttributeError；重定向到日志文件。"""
    if sys.stdout is not None and sys.stderr is not None:
        return
    try:
        log = Path(os.environ.get("TEMP", str(ROOT))) / "siphon-console.log"
        f = open(log, "a", encoding="utf-8", buffering=1)
    except Exception:
        f = open(os.devnull, "w", encoding="utf-8")
    if sys.stdout is None:
        sys.stdout = f
    if sys.stderr is None:
        sys.stderr = f


def main() -> int:
    _ensure_std_streams()
    ap = argparse.ArgumentParser(description="SiphonGe 控制台宿主")
    ap.add_argument("--port", type=int, default=17999)
    ap.add_argument("--browser", action="store_true", help="用默认浏览器打开（默认走 Edge 应用窗口）")
    ap.add_argument("--no-open", action="store_true", help="只起服务，不自动打开窗口")
    ap.add_argument("--no-tray", action="store_true", help="不建托盘，前台运行（Ctrl+C 退出）")
    ap.add_argument("--edge-app", action="store_true", help="用 Edge 应用窗口承载界面（默认是内置原生窗口）")
    ap.add_argument("--shot", default="", help="开发自检：加载完成后把窗口存成 PNG 并退出")
    ap.add_argument("--quit", action="store_true", help="让正在运行的实例退出")
    args = ap.parse_args()

    url = console_url(args.port)

    if args.quit:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", args.port, timeout=2)
            conn.request("POST", "/host/quit", headers={UI_HEADER: "1", "Content-Length": "0"})
            code = conn.getresponse().status
            print("已请求退出" if code == 200 else f"被拒绝（HTTP {code}）：请用托盘菜单退出")
        except Exception:
            print("没有实例在运行")
        return 0

    if not claim_single_instance():
        # 已有实例：把它的窗口拉到前面就退出
        if args.no_open or not instance_alive(args.port):
            print("控制台已在运行（端口 %d）" % args.port)
        else:
            open_console(url, args.browser)
        return 0

    try:
        srv = make_server(args.port)
    except OSError as e:
        if e.errno in (errno.EADDRINUSE, 10048):
            if not args.no_open:
                open_console(url, args.browser)
            print(f"端口 {args.port} 已被占用，直接复用已有控制台")
            return 0
        raise

    print(f"SiphonGe Console  {url}")
    print(f"  config : {CONFIG}")
    print(f"  kernel : {API_HOST}:{API_PORT}  secret={'set' if API_SECRET else 'empty'}")
    print(f"  core   : {'running pid=%d' % core_pid() if core_pid() else 'not running'}")

    # 托盘与前台都靠这个线程收请求；主线程只负责消息循环
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    if not args.no_tray:
        qt = load_qt()
        if qt is not None:
            try:
                return run_tray(qt, srv, url, args)
            finally:
                restore_sysproxy_on_exit()
        print("  tray   : 未找到 .pylibs/PyQt6，降级为前台模式")

    print("Ctrl+C 退出（不会停内核）")
    if not args.no_open:
        threading.Timer(0.6, lambda: open_console(url, args.browser)).start()
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nbye")
    finally:
        restore_sysproxy_on_exit()
        srv.shutdown()
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


