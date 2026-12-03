"""Monochrome toolbar glyphs painted at the device pixel ratio."""

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QIcon, QPainter, QPen, QPixmap, QPolygonF
from PySide6.QtWidgets import QStyle

SP = QStyle.StandardPixmap
LINES = {
    SP.SP_DialogOpenButton: (
        ((2, 12), (2, 4), (6, 4), (8, 6), (14, 6)),
        ((2, 12), (5, 7), (15, 7), (12, 12), (2, 12)),
    ),
    SP.SP_DialogSaveButton: (
        ((3, 2), (11, 2), (13, 4), (13, 14), (3, 14), (3, 2)),
        ((5, 2), (5, 6), (11, 6), (11, 2)),
        ((5, 14), (5, 9), (11, 9), (11, 14)),
    ),
    SP.SP_FileDialogContentsView: (((10, 10), (14, 14)),),
    SP.SP_DriveNetIcon: (
        ((8, 6), (8, 9), (3, 9), (3, 11)),
        ((8, 9), (13, 9), (13, 11)),
    ),
    SP.SP_BrowserReload: (((12, 2), (12, 6), (8, 6)),),
    SP.SP_MessageBoxInformation: (((8, 7), (8, 11)),),
    SP.SP_FileDialogDetailedView: (
        ((2, 4), (5, 4)),
        ((8, 4), (14, 4)),
        ((5, 2), (5, 6)),
        ((2, 8), (9, 8)),
        ((12, 8), (14, 8)),
        ((11, 6), (11, 10)),
        ((2, 12), (5, 12)),
        ((8, 12), (14, 12)),
        ((6, 10), (6, 14)),
    ),
    SP.SP_DialogApplyButton: (((3, 4), (13, 4), (9, 8), (9, 12), (7, 13), (7, 8), (3, 4)),),
}


def toolbar_icon(symbol, ratio, palette):
    icon = QIcon()
    for group, mode in (
        (palette.ColorGroup.Active, QIcon.Mode.Normal),
        (palette.ColorGroup.Disabled, QIcon.Mode.Disabled),
    ):
        color = palette.color(group, palette.ColorRole.ButtonText)
        pixmap = QPixmap(round(16 * ratio), round(16 * ratio))
        pixmap.setDevicePixelRatio(ratio)
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(
            QPen(
                color,
                1.25,
                Qt.PenStyle.SolidLine,
                Qt.PenCapStyle.RoundCap,
                Qt.PenJoinStyle.RoundJoin,
            )
        )
        for points in LINES.get(symbol, ()):
            painter.drawPolyline(QPolygonF([QPointF(x, y) for x, y in points]))
        if symbol == SP.SP_MediaPlay:
            painter.setBrush(color)
            painter.drawPolygon(QPolygonF([QPointF(5, 3), QPointF(13, 8), QPointF(5, 13)]))
        elif symbol == SP.SP_MediaStop:
            painter.setBrush(color)
            painter.drawRect(QRectF(4, 4, 8, 8))
        elif symbol == SP.SP_DriveNetIcon:
            for x, y in ((6, 2), (1, 11), (11, 11)):
                painter.drawRect(QRectF(x, y, 4, 3))
        elif symbol == SP.SP_FileDialogContentsView:
            painter.drawEllipse(QRectF(2, 2, 9, 9))
        elif symbol == SP.SP_MessageBoxInformation:
            painter.drawEllipse(QRectF(1.7, 1.7, 12.6, 12.6))
            painter.drawPoint(QPointF(8, 4.7))
        elif symbol == SP.SP_BrowserReload:
            painter.drawArc(QRectF(2.5, 2.5, 11, 11), 44 * 16, 310 * 16)
        painter.end()
        icon.addPixmap(pixmap, mode)
    return icon
