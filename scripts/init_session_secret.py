"""Kept for compatibility: creates every installation secret (see init_secrets.py)."""
import runpy
from pathlib import Path

runpy.run_path(str(Path(__file__).with_name('init_secrets.py')), run_name='__main__')
