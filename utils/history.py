"""Operation history manager for CryptoTool."""
from collections import deque
from datetime import datetime


class OperationHistory:
    """Maintains a history of crypto operations."""

    def __init__(self, max_size: int = 100):
        self._history = deque(maxlen=max_size)

    def add(self, algorithm: str, operation: str, success: bool, details: str = ''):
        self._history.appendleft({
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'algorithm': algorithm,
            'operation': operation,
            'success': success,
            'details': details,
        })

    def get_all(self) -> list:
        return list(self._history)

    def clear(self):
        self._history.clear()

    def __len__(self):
        return len(self._history)
