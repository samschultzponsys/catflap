"""Entry point for CatFlap.exe (the windowed app) in the Windows build."""
import sys

from catflap.launch import tray

sys.exit(tray())
