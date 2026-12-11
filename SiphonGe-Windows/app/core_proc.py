"""内核进程的启停。

TUN 需要管理员，所以启动走 ShellExecuteW(runas)；程序本身不提权，
避免整个 UI 以高权限运行。停止同理：用一个提权的 taskkill，
而不是试图从普通权限进程去 TerminateProcess 一个高权限子进程。
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

SW_HIDE = 0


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


def is_running() -> bool:
    try:
        out = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq siphonge-core.exe", "/NH"],
            capture_output=True, text=True, timeout=5, creationflags=0x08000000,
        ).stdout
        return "siphonge-core.exe" in out
    except Exception:
        return False


def start(l: Launch) -> None:
    """以管理员身份启动内核。返回时进程可能还没绑定端口，调用方轮询 alive()。"""
    shell32 = ctypes.windll.shell32
    rc = shell32.ShellExecuteW(None, "runas", str(l.exe), l.params(),
                               str(l.workdir), SW_HIDE)
    if rc <= 32:
        raise OSError(f"提权启动失败（ShellExecuteW={rc}），可能是 UAC 被拒绝")


def stop() -> None:
    """提权 taskkill。内核没有 UI 句柄，只能按映像名。"""
    shell32 = ctypes.windll.shell32
    rc = shell32.ShellExecuteW(None, "runas", "taskkill",
                               "/F /IM siphonge-core.exe", None, SW_HIDE)
    if rc <= 32:
        raise OSError(f"提权停止失败（ShellExecuteW={rc}）")


def wait_ready(alive, timeout: float = 20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if alive():
            return True
        time.sleep(0.35)
    return False


def open_log_dir(l: Launch) -> None:
    os.startfile(str(l.workdir))  # noqa: S606 - 只在 Windows 上用
