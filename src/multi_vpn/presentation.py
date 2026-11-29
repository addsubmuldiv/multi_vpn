"""Shared connection labels, colors and runtime icons for the Qt interface."""
from dataclasses import dataclass
from PySide6.QtCore import Qt, QRectF
from PySide6.QtGui import QColor, QIcon, QPainter, QPen, QPixmap


@dataclass(frozen=True)
class Appearance:
    title: str
    button: str
    color: str
    background: str
    mark: str


STATES = {
    'disconnected': Appearance('未连接', '连接', '#64748b', '#f1f5f9', ''),
    'connecting': Appearance('连接中…', '连接中…', '#2563eb', '#eff6ff', '…'),
    'certificate': Appearance('等待证书确认', '等待验证…', '#a16207', '#fffbeb', '!'),
    'sms': Appearance('等待短信验证', '等待验证…', '#a16207', '#fffbeb', '!'),
    'connected': Appearance('已连接', '已连接', '#15803d', '#f0fdf4', '✓'),
    'partial_failure': Appearance('部分连接失败', '重新连接', '#a16207', '#fffbeb', '!'),
    'disconnecting': Appearance('断开中…', '断开中…', '#64748b', '#f1f5f9', '…'),
    'failed': Appearance('连接失败', '重新连接', '#b91c1c', '#fef2f2', '×'),
    'interrupted': Appearance('连接中断', '重新连接', '#b91c1c', '#fef2f2', '×'),
}


def _draw_state_mark(painter, mark):
    if mark == '✓':
        painter.drawLine(13, 24, 21, 32)
        painter.drawLine(21, 32, 35, 16)
    elif mark == '×':
        painter.drawLine(16, 16, 32, 32)
        painter.drawLine(32, 16, 16, 32)
    elif mark == '!':
        painter.drawLine(24, 13, 24, 26)
        painter.drawPoint(24, 34)
    elif mark == '…':
        for x in (14, 24, 34):
            painter.drawPoint(x, 24)


def state_icon(state):
    appearance = STATES[state]
    pixmap = QPixmap(48, 48)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing)
    painter.setPen(Qt.NoPen)
    painter.setBrush(QColor(appearance.color))
    painter.drawEllipse(QRectF(3, 3, 42, 42))
    painter.setPen(QPen(QColor('white'), 4, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    _draw_state_mark(painter, appearance.mark)
    painter.end()
    icon = QIcon()
    icon.addPixmap(pixmap, QIcon.Normal)
    icon.addPixmap(pixmap, QIcon.Disabled)
    return icon


def macos_tray_icon(state):
    pixmap = QPixmap(48, 48)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing)
    painter.setPen(Qt.NoPen)
    painter.setBrush(Qt.white)
    painter.drawRoundedRect(QRectF(5, 5, 38, 38), 8, 8)

    painter.setCompositionMode(QPainter.CompositionMode_DestinationOut)
    painter.setBrush(Qt.NoBrush)
    painter.setPen(QPen(Qt.black, 3, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    painter.drawLine(9, 14, 19, 14)
    painter.drawLine(19, 14, 28, 21)
    painter.drawLine(9, 24, 27, 24)
    painter.drawLine(9, 34, 19, 34)
    painter.drawLine(19, 34, 28, 27)
    painter.drawEllipse(QRectF(27, 18, 12, 12))
    painter.translate(33, 24)
    painter.scale(0.33, 0.33)
    painter.translate(-24, -24)
    painter.setPen(QPen(QColor('black'), 5, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    _draw_state_mark(painter, STATES[state].mark)
    painter.end()
    icon = QIcon(pixmap)
    icon.setIsMask(True)
    return icon


def badged_icon(base, state, icons):
    pixmap = base.pixmap(64, 64)
    if pixmap.isNull():
        return icons[state]
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing)
    painter.setPen(Qt.NoPen)
    painter.setBrush(QColor('white'))
    painter.drawEllipse(QRectF(36, 36, 28, 28))
    painter.drawPixmap(38, 38, 24, 24, icons[state].pixmap(48, 48))
    painter.end()
    return QIcon(pixmap)


def set_state(widget, state):
    if widget.property('state') != state:
        widget.setProperty('state', state)
        widget.style().unpolish(widget)
        widget.style().polish(widget)
        widget.update()


STYLE = '''
    QWidget { font-size: 14px; }
    QLabel#title { font-size: 28px; font-weight: 700; }
    QLabel#heading { font-size: 22px; font-weight: 600; }
    QLabel#connectionStatus { font-size: 23px; font-weight: 700; }
    QLabel#summary { font-weight: 600; padding: 6px 10px; border-radius: 6px; }
    QWidget#statusPanel { border: 1px solid palette(mid); border-radius: 8px; }
    QPushButton { padding: 9px 16px; }
    QPushButton#primary { background: #2563eb; color: white; border: 1px solid #2563eb; border-radius: 6px; font-weight: 600; }
    QPushButton#primary:hover { background: #1d4ed8; }
    QPushButton#primary:disabled { background: palette(button); color: palette(button-text); border-color: palette(mid); }
    QPushButton#exitButton { background: transparent; border: none; padding: 6px 10px; }
    QPushButton#exitButton:hover { background: #fef2f2; color: #b91c1c; }
    QProgressBar { border: none; background: palette(mid); border-radius: 2px; }
    QProgressBar::chunk { background: #2563eb; }
    QLineEdit,QSpinBox,QListWidget,QPlainTextEdit { padding: 7px; }
    QListWidget::item { padding: 12px 4px; }
'''
for name, appearance in STATES.items():
    STYLE += f'''
        QWidget#statusPanel[state="{name}"] {{ border-color: {appearance.color}; }}
        QLabel#summary[state="{name}"] {{ color: {appearance.color}; background: {appearance.background}; }}
    '''
    if name in {'connected', 'connecting', 'sms', 'certificate'}:
        STYLE += f'''
            QPushButton#primary[state="{name}"]:disabled {{ background: {appearance.color}; color: white; border-color: {appearance.color}; }}
        '''


def install_style(app):
    app.setStyle('Fusion')
    app.setStyleSheet(STYLE)
    # Qt caches stylesheet palettes for polished widgets. Reapply it after
    # Qt has delivered the new system palette to the open windows.
    app.paletteChanged.connect(lambda _palette: app.setStyleSheet(STYLE), Qt.QueuedConnection)
