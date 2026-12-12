"""内核进程的启停与身份识别。

两条原则：

1. 不提权整个 UI：启动/停止都用 ShellExecuteW(runas) 拉起一次性提权进程，完成即退。
2. **只操作自己这一个实例的内核**：按 PID 操作，且 PID 的镜像完整路径必须等于本实例的
   `bin\\siphonge-core.exe`。绝不再用 `taskkill /IM siphonge-core.exe` —— 那会误杀同机
   其它目录的 SiphonGe 或用户自建的同类内核。
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

SW_HIDE = 0
CREATE_NO_WINDOW = 0x08000000
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
CORE_IMAGE = "siphonge-core.exe"


@dataclass
class Launch:
    exe: Path
    workdir: Path
    config: Path
    api_port: int = 19190
    secret: str = ""

    def params(self) -> str:
        return f'-f "{self.config}" -tun -tun-log -api 127.0.0.1:{self.api_port}'

    def cmdline(self) -> str:
        return f'"{self.exe}" {self.params()}'


def app_root() -> Path:
    """源码运行=项目根；打包运行=exe 所在目录（bin/ 与 exe 同级，方便改配置）。"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def resolve_launch() -> Launch:
    root = app_root()
    exe = root / "bin" / "siphonge-core.exe"
    cfg = root / "bin" / "config.yaml"
    if not exe.exists():
        raise FileNotFoundError(f"缺少内核二进制: {exe}（先跑 build/build.ps1）")
    if not cfg.exists():
        raise FileNotFoundError(f"缺少配置: {cfg}")
    return Launch(exe=exe, workdir=exe.parent, config=cfg)


# ---------------- 进程身份 ----------------

def _tasklist_pids(image: str = CORE_IMAGE) -> list[int]:
    """按映像名先粗筛 PID。tasklist 在中文 Windows 输出 GBK，不能按 UTF-8 解。"""
    try:
        proc = subprocess.run(
            ["tasklist", "/FI", f"IMAGENAME eq {image}", "/FO", "CSV", "/NH"],
            capture_output=True, timeout=5, creationflags=CREATE_NO_WINDOW,
        )
    except Exception:
        return []
    text = (proc.stdout or b"").decode("gbk", errors="replace")
    out: list[int] = []
    for line in text.splitlines():
        parts = [p.strip().strip('"') for p in line.split('","')]
        if len(parts) >= 2 and parts[0].lower() == image.lower():
            try:
                out.append(int(parts[1]))
            except ValueError:
                continue
    return out


def image_path(pid: int) -> str:
    """返回进程镜像的完整路径；拿不到（权限/已退出）返回空串。"""
    if not pid:
        return ""
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    k32.QueryFullProcessImageNameW.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)
    ]
    handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, int(pid))
    if not handle:
        return ""
    try:
        size = ctypes.c_uint32(2048)
        buf = ctypes.create_unicode_buffer(size.value)
        if not k32.QueryFullProcessImageNameW(ctypes.c_void_p(handle), 0, buf, ctypes.byref(size)):
            return ""
        return buf.value
    finally:
        ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(handle))


def core_pids(exe: Path | None = None) -> list[int]:
    """只返回"镜像路径 == 本实例内核"的 PID。这是所有启停判断的唯一入口。"""
    target = (exe or (app_root() / "bin" / CORE_IMAGE)).resolve()
    hit: list[int] = []
    for pid in _tasklist_pids():
        path = image_path(pid)
        if not path:
            continue
        try:
            if Path(path).resolve() == target:
                hit.append(pid)
        except OSError:
            continue
    return hit


def first_pid(exe: Path | None = None) -> int:
    pids = core_pids(exe)
    return pids[0] if pids else 0


def is_running() -> bool:
    return bool(core_pids())


# ---------------- 启停 ----------------

def start(l: Launch) -> None:
    """以管理员身份启动内核。返回时进程可能还没绑定端口，调用方轮询 alive()。"""
    shell32 = ctypes.windll.shell32
    rc = shell32.ShellExecuteW(None, "runas", str(l.exe), l.params(),
                               str(l.workdir), SW_HIDE)
    if rc <= 32:
        raise OSError(f"提权启动失败（ShellExecuteW={rc}），可能是 UAC 被拒绝")


def stop(pid: int | None = None) -> None:
    """停止本实例的内核。指定 pid 时先校验镜像路径，避免被调用方传错。"""
    if pid:
        target = (app_root() / "bin" / CORE_IMAGE).resolve()
        path = image_path(pid)
        if not path or Path(path).resolve() != target:
            raise RuntimeError(f"PID {pid} 不是本实例的内核，拒绝结束")
        pids = [pid]
    else:
        pids = core_pids()
    if not pids:
        return
    for p in pids:
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", "taskkill", f"/PID {p} /T /F", None, SW_HIDE
        )
        if rc <= 32:
            raise OSError(f"提权停止失败（ShellExecuteW={rc}）")


def wait_gone(pids: list[int], timeout: float = 10.0) -> bool:
    deadline = time.time() + timeout
    remaining = set(pids)
    while time.time() < deadline:
        remaining = {p for p in remaining if image_path(p)}
        if not remaining:
            return True
        time.sleep(0.25)
    return False


def wait_ready(alive, timeout: float = 20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if alive():
            return True
        time.sleep(0.35)
    return False


def open_log_dir(l: Launch) -> None:
    os.startfile(str(l.workdir))  # noqa: S606 - 只在 Windows 上用
