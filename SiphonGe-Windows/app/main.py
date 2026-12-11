"""SiphonGe Windows 桌面端入口。

启动顺序：探测内核配置 → 建控制面客户端 → 主窗口 + 托盘。
UI 不自动启动内核；启动内核是用户动作（会弹 UAC），避免开机就弹权限框。
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PYLIBS = ROOT.parent / ".pylibs"
if PYLIBS.exists() and str(PYLIBS) not in sys.path:
    sys.path.insert(0, str(PYLIBS))

from PyQt6.QtCore import QCoreApplication, Qt  # noqa: E402
from PyQt6.QtGui import QColor, QPalette  # noqa: E402,F401
from PyQt6.QtWidgets import QApplication, QMessageBox  # noqa: E402

import core_proc  # noqa: E402
from core_client import CoreClient  # noqa: E402
from window import MainWindow, Tray  # noqa: E402


def read_api(cfg: Path) -> tuple[int, str]:
    """从内核 yaml 里取控制面端口与密钥。只认这两行，不做完整 yaml 解析。"""
    port, secret = 19190, ""
    if not cfg.exists():
        return port, secret
    for line in cfg.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if s.startswith("external-controller:"):
            m = re.search(r":(\d+)\s*$", s)
            if m:
                port = int(m.group(1))
        elif s.startswith("secret:"):
            secret = s.split(":", 1)[1].strip().strip('"\'')
    return port, secret


def main() -> int:
    try:
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("HagimeLab.SiphonGe")
    except Exception:
        pass

    QCoreApplication.setAttribute(Qt.ApplicationAttribute.AA_DontCreateNativeWidgetSiblings, True)
    app = QApplication(sys.argv)
    app.setApplicationName("SiphonGe")
    app.setQuitOnLastWindowClosed(False)

    try:
        launch = core_proc.resolve_launch()
    except FileNotFoundError as e:
        QMessageBox.critical(None, "SiphonGe", str(e))
        return 2

    port, secret = read_api(launch.config)
    launch.api_port = port
    client = CoreClient("127.0.0.1", port, secret)

    win = MainWindow(client, launch)
    tray = Tray(win, app)
    app.aboutToQuit.connect(client.stop)

    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
