"""Utility helpers for CryptoTool."""
import re


def detect_encoding(text: str) -> list:
    """Auto-detect encoding formats present in the text."""
    detections = []
    stripped = text.strip()
    if not stripped:
        return detections
    if re.match(r'^[0-9A-Fa-f]+$', stripped) and len(stripped) % 2 == 0 and len(stripped) >= 2:
        detections.append('Hex')
    if re.match(r'^[01\s]+$', stripped) and len(stripped.replace(' ', '')) % 8 == 0:
        detections.append('Binary')
    try:
        import base64
        decoded = base64.b64decode(stripped, validate=True)
        if len(decoded) > 0 and all(32 <= b < 127 for b in decoded):
            detections.append('Base64')
    except Exception:
        pass
    try:
        stripped.encode('utf-8')
        if all(ord(c) < 128 for c in stripped):
            detections.append('ASCII')
        else:
            detections.append('UTF-8')
    except UnicodeDecodeError:
        pass
    return detections


def count_characters(text: str) -> dict:
    """Count characters, words, and lines in text."""
    return {
        'characters': len(text),
        'words': len(text.split()) if text else 0,
        'lines': text.count('\n') + 1 if text else 0,
        'bytes': len(text.encode('utf-8')),
    }
