#!/data/data/com.termux/files/usr/bin/python
"""Android share-sheet entry point. URL is handled locally and never logged."""
import sys, runpy
from pathlib import Path
script=Path.home()/".local/bin/ctf-bridge-v5.2-secure-intake.py"
if len(sys.argv)!=2: print("No URL received."); raise SystemExit(2)
sys.argv=[str(script),sys.argv[1]]
runpy.run_path(str(script),run_name="__main__")
