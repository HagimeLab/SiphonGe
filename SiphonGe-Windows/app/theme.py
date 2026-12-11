"""主题：深/浅两套色板 + QSS 生成。

刻意不用 Material 那种大面积圆角卡片堆叠，改成"低对比底板 + 一条高亮线"，
接近系统工具的气质；所有控件共享同一组变量，切换主题只换字典。
"""

from __future__ import annotations

DARK = {
    "bg": "#0B0F16",
    "panel": "#111823",
    "panel2": "#161F2C",
    "line": "#1F2A3A",
    "text": "#E6EDF7",
    "muted": "#7C8CA3",
    "accent": "#38BDF8",
    "accent_dim": "#1D4E63",
    "ok": "#34D399",
    "warn": "#FBBF24",
    "err": "#F87171",
    "up": "#38BDF8",
    "down": "#A78BFA",
}

LIGHT = {
    "bg": "#F4F6FA",
    "panel": "#FFFFFF",
    "panel2": "#EDF1F7",
    "line": "#DDE3EC",
    "text": "#111827",
    "muted": "#6B7280",
    "accent": "#0EA5E9",
    "accent_dim": "#BAE6FD",
    "ok": "#059669",
    "warn": "#D97706",
    "err": "#DC2626",
    "up": "#0EA5E9",
    "down": "#7C3AED",
}


def palette(dark: bool) -> dict[str, str]:
    return dict(DARK if dark else LIGHT)


def qss(c: dict[str, str]) -> str:
    return f"""
* {{
    font-family: "Microsoft YaHei UI", "Segoe UI", sans-serif;
    font-size: 13px;
    color: {c['text']};
    outline: none;
}}
QWidget#Root {{ background: {c['bg']}; border: 1px solid {c['line']}; }}
QStackedWidget, QStackedWidget > QWidget, QWidget#Page {{ background: transparent; }}
QWidget#TitleBar {{ background: transparent; }}
QLabel#Brand {{ font-size: 15px; font-weight: 600; letter-spacing: 1px; }}
QLabel#Muted {{ color: {c['muted']}; }}
QLabel#Value {{ font-size: 22px; font-weight: 600; }}
QLabel#Caption {{ color: {c['muted']}; font-size: 11px; }}

QPushButton {{
    background: {c['panel2']}; border: 1px solid {c['line']};
    border-radius: 6px; padding: 7px 14px;
}}
QPushButton:hover {{ border-color: {c['accent']}; }}
QPushButton:pressed {{ background: {c['panel']}; }}
QPushButton#Primary {{
    background: {c['accent']}; color: {c['bg']}; border: none; font-weight: 600;
}}
QPushButton#Primary:hover {{ background: {c['ok']}; }}
QPushButton#Ghost {{ background: transparent; border: none; color: {c['muted']}; padding: 6px 10px; }}
QPushButton#Ghost:hover {{ color: {c['text']}; background: {c['panel2']}; border-radius: 8px; }}
QPushButton#Ghost:checked {{ color: {c['accent']}; background: {c['accent_dim']}; border-radius: 8px; }}
QPushButton#Win {{ background: transparent; border: none; border-radius: 0; padding: 6px 12px; }}
QPushButton#Win:hover {{ background: {c['panel2']}; }}
QPushButton#Close:hover {{ background: {c['err']}; color: #fff; }}

QFrame#Card {{
    background: {c['panel']}; border: 1px solid {c['line']}; border-radius: 10px;
}}
QFrame#Divider {{ background: {c['line']}; max-height: 1px; border: none; }}

QListWidget {{ background: transparent; border: none; alternate-background-color: {c['panel']}; }}
QListWidget::item {{ padding: 9px 12px; border-radius: 6px; }}
QListWidget::item:selected {{ background: {c['accent_dim']}; color: {c['text']}; }}
QListWidget::item:hover {{ background: {c['panel2']}; }}
QLabel#ColHead {{ color: {c['muted']}; font-size: 11px; padding: 0 12px; }}

QTableWidget {{ background: transparent; border: none; }}
QTableWidget::item {{ padding: 5px 8px; border-bottom: 1px solid {c['line']}; }}
QTableWidget::item:selected {{ background: {c['accent_dim']}; color: {c['text']}; }}
QHeaderView::section {{
    background: transparent; color: {c['muted']}; border: none;
    border-bottom: 1px solid {c['line']}; padding: 6px 8px; font-size: 11px;
}}
QTableCornerButton::section {{ background: transparent; border: none; }}

QPlainTextEdit {{
    background: {c['panel']}; border: 1px solid {c['line']}; border-radius: 8px;
    font-family: "Cascadia Mono", "JetBrains Mono", Consolas, monospace; font-size: 12px;
    padding: 8px;
}}
QScrollBar:vertical {{ background: transparent; width: 8px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {c['line']}; border-radius: 4px; min-height: 24px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; }}

QLineEdit, QSpinBox, QComboBox {{
    background: {c['panel2']}; border: 1px solid {c['line']}; border-radius: 6px; padding: 6px 8px;
}}
QLineEdit:focus, QSpinBox:focus, QComboBox:focus {{ border-color: {c['accent']}; }}

QCheckBox::indicator {{
    width: 34px; height: 18px; border-radius: 9px;
    background: {c['line']}; border: 1px solid {c['line']};
}}
QCheckBox::indicator:checked {{ background: {c['accent']}; border-color: {c['accent']}; }}

QToolTip {{
    background: {c['panel2']}; color: {c['text']}; border: 1px solid {c['line']}; padding: 4px 8px;
}}
"""
