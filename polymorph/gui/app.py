"""Qt entry point and application-wide preferences."""

import argparse
import logging
import sys
from pathlib import Path

from PySide6.QtCore import QLibraryInfo, QSettings, Qt, QTimer, QTranslator
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication


def apply_theme(app, settings):
    name = settings.value("appearance/theme", "system")
    if name == "system":
        name = "dark" if app.styleHints().colorScheme() == Qt.ColorScheme.Dark else "light"
    dark = name == "dark"
    colors = {
        "Window": ("#f0f1f3", "#292c30"),
        "WindowText": ("#1e242b", "#e5e8eb"),
        "Base": ("#ffffff", "#202226"),
        "AlternateBase": ("#f5f7f9", "#25282d"),
        "Text": ("#1e242b", "#e5e8eb"),
        "Button": ("#f6f7f8", "#30343a"),
        "ButtonText": ("#242c35", "#e5e8eb"),
        "Mid": ("#c5ccd3", "#3b4149"),
        "Light": ("#fafbfc", "#41464e"),
        "Dark": ("#a7b0ba", "#15191e"),
        "Highlight": ("#315e88", "#426487"),
        "HighlightedText": ("#ffffff", "#ffffff"),
        "Link": ("#295981", "#91b8e3"),
        "PlaceholderText": ("#59616d", "#adb7c1"),
        "ToolTipBase": ("#f5f6f8", "#333941"),
        "ToolTipText": ("#1e242b", "#e5e8eb"),
    }
    palette = QPalette()
    for role, options in colors.items():
        palette.setColor(getattr(QPalette.ColorRole, role), QColor(options[dark]))
    for role in (
        QPalette.ColorRole.Text,
        QPalette.ColorRole.WindowText,
        QPalette.ColorRole.ButtonText,
    ):
        palette.setColor(
            QPalette.ColorGroup.Disabled, role, QColor("#9097a1" if not dark else "#828a94")
        )
    app.setPalette(palette)
    font = app.font()
    font.setPointSize(settings.value("appearance/font", 10, int))
    app.setFont(font)
    app.setStyleSheet(
        """
        QToolBar { spacing: 4px; padding: 3px; border-bottom: 1px solid palette(mid); }
        QToolButton { padding: 4px 5px; }
        QHeaderView::section { border: 0; border-right: 1px solid palette(mid);
                               border-bottom: 1px solid palette(mid); padding: 3px 6px; }
        QDockWidget::title { background: palette(alternate-base); padding: 5px;
                             border-bottom: 1px solid palette(mid); }
        QMainWindow::separator { width: 5px; height: 5px; background: palette(window); }
        QStatusBar { border-top: 1px solid palette(mid); }
        QTableView, QTreeView, QPlainTextEdit { border: 1px solid palette(mid); }
    """
    )


def main() -> int:
    if len(sys.argv) == 4 and sys.argv[1] == "--function-worker":
        from polymorph.core.functions import execute_source

        return execute_source(Path(sys.argv[2]), Path(sys.argv[3]))
    parser = argparse.ArgumentParser(prog="polymorph-studio")
    parser.add_argument("capture", type=Path, nargs="?")
    parser.add_argument("--smoke-test", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    app = QApplication([sys.argv[0]])
    QSettings.setDefaultFormat(QSettings.Format.IniFormat)
    app.setOrganizationName("PolymorphStudio")
    app.setApplicationName("Polymorph Studio")
    app.setStyle("Fusion")
    settings = QSettings()
    apply_theme(app, settings)
    app.styleHints().colorSchemeChanged.connect(lambda _: apply_theme(app, settings))
    translations = []
    if settings.value("appearance/language", "en") == "es":
        qt = QTranslator(app)
        location = QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)
        if qt.load("qtbase_es", location):
            app.installTranslator(qt)
            translations.append(qt)
        translator = QTranslator(app)
        if translator.load(str(Path(__file__).with_name("es.qm"))):
            app.installTranslator(translator)
            translations.append(translator)
    from polymorph.gui.window import Window

    window = Window(settings)
    window.show()
    if args.capture:
        window.open_path(args.capture, args.capture.suffix.casefold() == ".polymorph")
    if args.smoke_test:
        # Exercise the event loop, paint path and, when provided, capture import.
        def smoke_done():
            if args.capture and "load" in window.pending_jobs:
                QTimer.singleShot(100, smoke_done)
            else:
                app.exit(int(bool(args.capture) and window.model.rowCount() == 0))

        QTimer.singleShot(150, smoke_done)
    return app.exec()
