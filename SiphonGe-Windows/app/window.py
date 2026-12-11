"""主窗口与托盘。

结构：无边框圆角壳 → 顶部标题栏 → 左侧 60px 图标导航 → 右侧五页堆栈。
数据全部来自内核 REST 面，UI 本身不持有任何代理状态，重启 UI 不影响转发。
"""

from __future__ import annotations

import time
from collections import deque

from PyQt6.QtCore import QObject, QPoint, QRectF, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QIcon, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap
from PyQt6.QtWidgets import (
    QCheckBox, QComboBox, QFrame, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QListWidget, QListWidgetItem, QPlainTextEdit, QPushButton, QStackedWidget,
    QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

import core_proc
import theme
from core_client import ApiError, Conn, CoreClient


def fmt_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024
    return f"{n:.1f} GB"


def fmt_rate(n: float) -> str:
    return fmt_bytes(n) + "/s"


class Bridge(QObject):
    traffic = pyqtSignal(dict)
    log = pyqtSignal(dict)


class SparkLine(QWidget):
    """上下行速率曲线。环形缓冲 90 个点，自动按窗口最大值归一化。"""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.up: deque[float] = deque([0.0] * 90, maxlen=90)
        self.down: deque[float] = deque([0.0] * 90, maxlen=90)
        self.c = theme.palette(True)
        self.setMinimumHeight(96)

    def push(self, up: float, down: float) -> None:
        self.up.append(up)
        self.down.append(down)
        self.update()

    def set_palette(self, c: dict[str, str]) -> None:
        self.c = c
        self.update()

    def _path(self, values, w: float, h: float, peak: float):
        path = QPainterPath()
        n = len(values)
        for i, v in enumerate(values):
            x = w * i / (n - 1)
            y = h - (v / peak) * (h - 6) - 3
            if i == 0:
                path.moveTo(x, y)
            else:
                path.lineTo(x, y)
        return path

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        peak = max(max(self.up), max(self.down), 1024.0)

        # 基准网格：三条水平线，比满屏点阵克制
        p.setPen(QPen(QColor(self.c["line"]), 1, Qt.PenStyle.DotLine))
        for i in (1, 2, 3):
            y = h * i / 4
            p.drawLine(0, int(y), int(w), int(y))

        for values, color in ((self.down, self.c["down"]), (self.up, self.c["up"])):
            path = self._path(values, w, h, peak)
            grad = QLinearGradient(0, 0, 0, h)
            col = QColor(color)
            col.setAlpha(60)
            grad.setColorAt(0.0, col)
            col2 = QColor(color)
            col2.setAlpha(0)
            grad.setColorAt(1.0, col2)
            fill = QPainterPath(path)
            fill.lineTo(w, h)
            fill.lineTo(0, h)
            fill.closeSubpath()
            p.fillPath(fill, grad)
            p.setPen(QPen(QColor(color), 1.6))
            p.drawPath(path)
        p.end()


class StatCard(QFrame):
    def __init__(self, title: str, accent_key: str, parent=None):
        super().__init__(parent)
        self.setObjectName("Card")
        self.accent_key = accent_key
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 12, 14, 12)
        lay.setSpacing(2)
        self.cap = QLabel(title)
        self.cap.setObjectName("Caption")
        self.val = QLabel("0 B/s")
        self.val.setObjectName("Value")
        self.sub = QLabel("累计 0 B")
        self.sub.setObjectName("Caption")
        lay.addWidget(self.cap)
        lay.addWidget(self.val)
        lay.addWidget(self.sub)

    def set_text(self, value: str, sub: str) -> None:
        self.val.setText(value)
        self.sub.setText(sub)

    def set_palette(self, c: dict[str, str]) -> None:
        self.val.setStyleSheet(f"color: {c[self.accent_key]};")


class MainWindow(QWidget):
    def __init__(self, client: CoreClient, launch: core_proc.Launch):
        super().__init__()
        self.client = client
        self.launch = launch
        self.dark = True
        self.c = theme.palette(True)
        self._drag: QPoint | None = None
        self._conns: list[Conn] = []
        self.total_up = 0
        self.total_down = 0
        self._started = False

        self.setObjectName("Root")
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Window)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.resize(900, 580)
        self.setWindowTitle("SiphonGe")

        self.bridge = Bridge()
        self.bridge.traffic.connect(self._on_traffic)
        self.bridge.log.connect(self._on_log)

        self._build()
        self._apply_theme()
        self._wire()

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(1500)
        QTimer.singleShot(200, self.refresh)

    # ---------------- 构建 ----------------

    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # 标题栏
        bar = QWidget()
        bar.setObjectName("TitleBar")
        bar.setFixedHeight(44)
        bl = QHBoxLayout(bar)
        bl.setContentsMargins(16, 0, 6, 0)
        bl.setSpacing(8)
        brand = QLabel("SIPHONGE")
        brand.setObjectName("Brand")
        self.dot = QLabel("●")
        self.dot.setStyleSheet("color:#F87171;")
        self.state = QLabel("内核未运行")
        self.state.setObjectName("Muted")
        bl.addWidget(brand)
        bl.addSpacing(6)
        bl.addWidget(self.dot)
        bl.addWidget(self.state)
        bl.addStretch(1)
        for text, name, fn in (
            ("—", "Win", self.showMinimized),
            ("×", "Win", self.hide_to_tray),
        ):
            b = QPushButton(text)
            b.setObjectName("Close" if name == "Win" and text == "×" else name)
            b.setFixedSize(40, 32)
            b.clicked.connect(fn)
            bl.addWidget(b)
        root.addWidget(bar)

        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        root.addLayout(body, 1)

        # 左侧导航
        nav = QWidget()
        nav.setFixedWidth(60)
        nl = QVBoxLayout(nav)
        nl.setContentsMargins(8, 8, 8, 8)
        nl.setSpacing(6)
        self.nav_buttons: list[QPushButton] = []
        for idx, (glyph, tip) in enumerate(
            (("览", "总览"), ("点", "节点"), ("连", "连接"), ("志", "日志"), ("设", "设置"))
        ):
            b = QPushButton(glyph)
            b.setObjectName("Ghost")
            b.setFixedSize(44, 44)
            b.setCheckable(True)
            b.setToolTip(tip)
            b.clicked.connect(lambda _=False, i=idx: self.switch_page(i))
            nl.addWidget(b)
            self.nav_buttons.append(b)
        nl.addStretch(1)
        body.addWidget(nav)

        self.stack = QStackedWidget()
        body.addWidget(self.stack, 1)

        self.stack.addWidget(self._page_dashboard())
        self.stack.addWidget(self._page_proxies())
        self.stack.addWidget(self._page_conns())
        self.stack.addWidget(self._page_logs())
        self.stack.addWidget(self._page_settings())

        self.switch_page(0)

    def _page_dashboard(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(18, 10, 18, 16)
        lay.setSpacing(12)

        cards = QHBoxLayout()
        cards.setSpacing(12)
        self.card_up = StatCard("上行", "up")
        self.card_down = StatCard("下行", "down")
        cards.addWidget(self.card_up)
        cards.addWidget(self.card_down)
        lay.addLayout(cards)

        chart = QFrame()
        chart.setObjectName("Card")
        cl = QVBoxLayout(chart)
        cl.setContentsMargins(14, 12, 14, 10)
        cl.setSpacing(6)
        head = QHBoxLayout()
        t = QLabel("实时吞吐")
        t.setObjectName("Caption")
        self.peak = QLabel("峰值 —")
        self.peak.setObjectName("Caption")
        head.addWidget(t)
        head.addStretch(1)
        head.addWidget(self.peak)
        cl.addLayout(head)
        self.spark = SparkLine()
        cl.addWidget(self.spark, 1)
        lay.addWidget(chart, 1)

        foot = QHBoxLayout()
        self.mode_label = QLabel("模式 —")
        self.mode_label.setObjectName("Muted")
        self.node_label = QLabel("节点 —")
        self.node_label.setObjectName("Muted")
        foot.addWidget(self.mode_label)
        foot.addSpacing(18)
        foot.addWidget(self.node_label)
        foot.addStretch(1)
        self.btn_toggle = QPushButton("启动内核")
        self.btn_toggle.setObjectName("Primary")
        self.btn_toggle.setFixedWidth(120)
        foot.addWidget(self.btn_toggle)
        lay.addLayout(foot)
        return w

    def _page_proxies(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(18, 10, 18, 16)
        lay.setSpacing(10)
        row = QHBoxLayout()
        self.group_box = QComboBox()
        self.group_box.setMinimumWidth(200)
        row.addWidget(QLabel("策略组"))
        row.addWidget(self.group_box)
        row.addStretch(1)
        lay.addLayout(row)
        self.proxy_list = QListWidget()
        lay.addWidget(self.proxy_list, 1)
        return w

    def _page_conns(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(18, 10, 18, 16)
        lay.setSpacing(10)
        row = QHBoxLayout()
        self.conn_count = QLabel("0 条连接")
        self.conn_count.setObjectName("Muted")
        row.addWidget(self.conn_count)
        row.addStretch(1)
        btn = QPushButton("关闭选中")
        btn.clicked.connect(self._close_selected_conn)
        row.addWidget(btn)
        lay.addLayout(row)

        self.conn_table = QTableWidget(0, 6)
        self.conn_table.setHorizontalHeaderLabels(["协议", "目标", "出站", "↑", "↓", "规则"])
        self.conn_table.verticalHeader().setVisible(False)
        self.conn_table.setShowGrid(False)
        self.conn_table.setAlternatingRowColors(False)
        self.conn_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.conn_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        hh = self.conn_table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.conn_table.setColumnWidth(0, 56)
        for col in (1, 2, 5):
            hh.setSectionResizeMode(col, QHeaderView.ResizeMode.Stretch)
        for col in (3, 4):
            hh.setSectionResizeMode(col, QHeaderView.ResizeMode.Fixed)
            self.conn_table.setColumnWidth(col, 92)
        lay.addWidget(self.conn_table, 1)
        return w

    def _page_logs(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(18, 10, 18, 16)
        lay.setSpacing(8)
        row = QHBoxLayout()
        row.addWidget(QLabel("内核日志"))
        row.addStretch(1)
        clear = QPushButton("清空")
        clear.clicked.connect(lambda: self.log_view.clear())
        row.addWidget(clear)
        lay.addLayout(row)
        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(2000)
        lay.addWidget(self.log_view, 1)
        return w

    def _page_settings(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(18, 10, 18, 16)
        lay.setSpacing(14)

        def row(label: str, widget: QWidget) -> QHBoxLayout:
            r = QHBoxLayout()
            r.addWidget(QLabel(label))
            r.addStretch(1)
            r.addWidget(widget)
            return r

        self.inp_port = QLineEdit(str(self.launch.api_port))
        self.inp_port.setFixedWidth(120)
        self.inp_secret = QLineEdit(self.client.secret)
        self.inp_secret.setFixedWidth(220)
        self.chk_tun = QCheckBox()
        self.chk_tun.setChecked(True)
        self.chk_dark = QCheckBox()
        self.chk_dark.setChecked(True)
        self.mode_combo = QComboBox()
        self.mode_combo.addItems(["rule", "global", "direct"])

        lay.addLayout(row("控制面端口", self.inp_port))
        lay.addLayout(row("控制面密钥", self.inp_secret))
        lay.addLayout(row("内核启动时接管 TUN", self.chk_tun))
        lay.addLayout(row("深色主题", self.chk_dark))
        lay.addLayout(row("出站模式", self.mode_combo))
        btn = QPushButton("打开内核日志目录")
        btn.clicked.connect(lambda: core_proc.open_log_dir(self.launch))
        lay.addWidget(btn)
        lay.addStretch(1)
        return w

    # ---------------- 主题／交互 ----------------

    def _apply_theme(self) -> None:
        self.c = theme.palette(self.dark)
        self.setStyleSheet(theme.qss(self.c))
        self.spark.set_palette(self.c)
        self.card_up.set_palette(self.c)
        self.card_down.set_palette(self.c)
        self.dot.setStyleSheet(f"color:{self.c['err']};")

    def _wire(self) -> None:
        self.btn_toggle.clicked.connect(self.toggle_core)
        self.chk_dark.toggled.connect(self._toggle_theme)
        self.mode_combo.currentTextChanged.connect(self._set_mode)
        self.group_box.currentTextChanged.connect(self._load_group)

    def _toggle_theme(self, dark: bool) -> None:
        self.dark = dark
        self._apply_theme()

    def switch_page(self, idx: int) -> None:
        self.stack.setCurrentIndex(idx)
        for i, b in enumerate(self.nav_buttons):
            b.setChecked(i == idx)

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        path = QPainterPath()
        path.addRoundedRect(QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5), 12, 12)
        p.fillPath(path, QColor(self.c["bg"]))
        p.setPen(QPen(QColor(self.c["line"]), 1))
        p.drawPath(path)
        p.end()

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton and e.position().y() < 44:
            self._drag = e.globalPosition().toPoint() - self.frameGeometry().topLeft()
        super().mousePressEvent(e)

    def mouseMoveEvent(self, e):
        if self._drag and e.buttons() & Qt.MouseButton.LeftButton:
            self.move(e.globalPosition().toPoint() - self._drag)
        super().mouseMoveEvent(e)

    def mouseReleaseEvent(self, e):
        self._drag = None
        super().mouseReleaseEvent(e)

    def hide_to_tray(self) -> None:
        self.hide()

    # ---------------- 内核控制 ----------------

    def toggle_core(self) -> None:
        try:
            if core_proc.is_running():
                core_proc.stop()
                self._set_state("正在停止…", "warn")
            else:
                core_proc.start(self.launch)
                self._set_state("正在启动…", "warn")
                if core_proc.wait_ready(self.client.alive, 25):
                    self._set_state("内核已就绪", "ok")
                    self._start_streams()
                else:
                    self._set_state("启动超时（看 UAC 是否被拒）", "err")
        except Exception as e:  # noqa: BLE001 - 启动失败统一提示
            self._set_state(str(e), "err")

    def _start_streams(self) -> None:
        if self._started:
            return
        self._started = True
        self.client.start_streams(
            lambda d: self.bridge.traffic.emit(d),
            lambda d: self.bridge.log.emit(d),
        )

    def _set_state(self, text: str, tone: str) -> None:
        self.state.setText(text)
        self.dot.setStyleSheet(f"color:{self.c[tone]};")

    # ---------------- 刷新 ----------------

    def refresh(self) -> None:
        try:
            cfg = self.client.configs()
        except ApiError:
            self._set_state("内核未运行", "err")
            self.btn_toggle.setText("启动内核")
            return

        self._set_state("内核已就绪", "ok")
        self.btn_toggle.setText("停止内核")
        self._start_streams()

        mode = cfg.get("mode", "—")
        self.mode_label.setText(f"模式 {mode}")
        if self.mode_combo.currentText() != mode and not self.mode_combo.hasFocus():
            self.mode_combo.blockSignals(True)
            self.mode_combo.setCurrentText(mode)
            self.mode_combo.blockSignals(False)

        try:
            proxies = self.client.proxies()
        except ApiError:
            proxies = {}
        if proxies:
            groups = [k for k, v in proxies.items() if v.get("all")]
            if groups and self.group_box.count() != len(groups):
                self.group_box.blockSignals(True)
                self.group_box.clear()
                self.group_box.addItems(groups)
                self.group_box.blockSignals(False)
            for name, v in proxies.items():
                if v.get("now"):
                    self.node_label.setText(f"节点 {v['now']}")

        try:
            page = self.client.connections()
            self._conns = page.conns
            self.total_up = page.up_total
            self.total_down = page.down_total
        except ApiError:
            self._conns = []
        self._render_conns()

    def _on_traffic(self, d: dict) -> None:
        # /traffic 给的是每秒增量；累计值来自 /connections 的 uploadTotal / downloadTotal
        up = float(d.get("up", 0))
        down = float(d.get("down", 0))
        self.spark.push(up, down)
        self.card_up.set_text(fmt_rate(up), f"累计 {fmt_bytes(self.total_up)}")
        self.card_down.set_text(fmt_rate(down), f"累计 {fmt_bytes(self.total_down)}")
        peak = max(max(self.spark.up), max(self.spark.down))
        self.peak.setText(f"峰值 {fmt_rate(peak)}")

    def _on_log(self, d: dict) -> None:
        payload = str(d.get("payload", ""))
        if not payload:
            return
        ts = time.strftime("%H:%M:%S")
        self.log_view.appendPlainText(f"{ts}  {payload}")

    def _render_conns(self) -> None:
        self.conn_count.setText(f"{len(self._conns)} 条连接")
        t = self.conn_table
        t.setRowCount(len(self._conns))
        for r, c in enumerate(self._conns):
            cells = (
                c.network,
                c.dest,
                c.chains[-1] if c.chains else "—",
                fmt_bytes(c.upload),
                fmt_bytes(c.download),
                c.rule or "—",
            )
            for col, text in enumerate(cells):
                item = QTableWidgetItem(text)
                if col == 0:
                    item.setData(Qt.ItemDataRole.UserRole, c.id)
                t.setItem(r, col, item)

    def _close_selected_conn(self) -> None:
        rows = {i.row() for i in self.conn_table.selectedIndexes()}
        for r in rows:
            item = self.conn_table.item(r, 0)
            if not item:
                continue
            cid = item.data(Qt.ItemDataRole.UserRole)
            try:
                self.client.close_connection(cid)
            except ApiError as e:
                self.log_view.appendPlainText(f"关闭失败: {e}")

    def _load_group(self, name: str) -> None:
        if not name:
            return
        try:
            proxies = self.client.proxies()
        except ApiError:
            return
        g = proxies.get(name) or {}
        self.proxy_list.clear()
        now = g.get("now")
        for n in g.get("all") or []:
            delay = ""
            hist = (proxies.get(n) or {}).get("history") or []
            if hist:
                delay = f"  {hist[-1].get('delay', 0)} ms"
            item = QListWidgetItem(("● " if n == now else "  ") + n + delay)
            item.setData(Qt.ItemDataRole.UserRole, n)
            self.proxy_list.addItem(item)

    def _set_mode(self, mode: str) -> None:
        try:
            self.client.set_mode(mode)
        except ApiError as e:
            self.log_view.appendPlainText(f"切换模式失败: {e}")


class Tray:
    """托盘：不起图标资源文件，直接画一个圆环，避免仓库里塞 png。"""

    def __init__(self, win: MainWindow, app):
        from PyQt6.QtWidgets import QSystemTrayIcon, QMenu

        self.win = win
        pix = QPixmap(64, 64)
        pix.fill(Qt.GlobalColor.transparent)
        p = QPainter(pix)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(QPen(QColor("#38BDF8"), 6))
        p.drawArc(QRectF(8, 8, 48, 48), 40 * 16, 280 * 16)
        p.end()

        self.icon = QSystemTrayIcon(QIcon(pix), app)
        self.icon.setToolTip("SiphonGe")
        menu = QMenu()
        menu.addAction("显示面板", win.showNormal)
        menu.addAction("启动/停止内核", win.toggle_core)
        menu.addSeparator()
        menu.addAction("退出", app.quit)
        self.icon.setContextMenu(menu)
        self.icon.activated.connect(self._on_click)
        self.icon.show()

    def _on_click(self, reason) -> None:
        from PyQt6.QtWidgets import QSystemTrayIcon

        if reason == QSystemTrayIcon.ActivationReason.Trigger:
            self.win.showNormal()
            self.win.raise_()
