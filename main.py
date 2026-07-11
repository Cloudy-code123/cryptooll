"""
CryptoTool - Professional Cryptography Toolkit
Main entry point for the application.
"""
import sys
import os

# Ensure the project root is on the path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Suppress noisy Qt platform warnings
os.environ.setdefault("QT_LOGGING_RULES", "qt.qpa.window=false;qt.qpa.input=false")

from PyQt6.QtWidgets import QApplication
from PyQt6.QtGui import QFont
from PyQt6.QtCore import Qt

# setHighDpiScaleFactorRoundingPolicy must be called before QApplication()
QApplication.setHighDpiScaleFactorRoundingPolicy(
    Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
)

from gui import CryptoToolWindow


def main():
    """Launch the CryptoTool application."""
    app = QApplication(sys.argv)
    app.setApplicationName("CryptoTool")
    app.setOrganizationName("CryptoTool")

    font = QFont("Segoe UI", 10)
    app.setFont(font)

    window = CryptoToolWindow()
    window.show()

    sys.exit(app.exec())


if __name__ == '__main__':
    main()
