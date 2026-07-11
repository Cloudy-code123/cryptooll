"""File manager for reading/writing files."""
import os
from pathlib import Path


def load_file(filepath: str) -> str:
    """Load text content from a file."""
    path = Path(filepath)
    if not path.exists():
        raise FileNotFoundError(f"File not found: {filepath}")
    if path.stat().st_size > 10 * 1024 * 1024:
        raise ValueError("File too large (max 10 MB)")
    encodings = ['utf-8', 'latin-1', 'ascii']
    for enc in encodings:
        try:
            return path.read_text(encoding=enc)
        except (UnicodeDecodeError, UnicodeError):
            continue
    raise UnicodeDecodeError('utf-8', b'', 0, 1, 'Unable to decode file')


def save_file(filepath: str, content: str) -> None:
    """Save text content to a file."""
    path = Path(filepath)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding='utf-8')


def get_recent_files(max_count: int = 10) -> list:
    """Get list of recently accessed files from a config."""
    config_path = Path.home() / '.cryptotool' / 'recent_files.txt'
    if not config_path.exists():
        return []
    try:
        lines = config_path.read_text(encoding='utf-8').strip().split('\n')
        return [l.strip() for l in lines if l.strip() and Path(l.strip()).exists()][:max_count]
    except Exception:
        return []


def add_recent_file(filepath: str, max_count: int = 10) -> None:
    """Add a file to the recent files list."""
    config_dir = Path.home() / '.cryptotool'
    config_dir.mkdir(exist_ok=True)
    config_path = config_dir / 'recent_files.txt'
    files = get_recent_files(max_count)
    if filepath in files:
        files.remove(filepath)
    files.insert(0, filepath)
    config_path.write_text('\n'.join(files[:max_count]), encoding='utf-8')
