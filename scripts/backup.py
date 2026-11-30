#!/usr/bin/env python3
"""SQLite 온라인 백업: python3 scripts/backup.py [대상 디렉터리]"""
import os, sqlite3, sys, time
from pathlib import Path
src = os.environ.get("INFRADESK_DB", "/data/infradesk.db")
dst = Path(sys.argv[1] if len(sys.argv) > 1 else "/data/backup"); dst.mkdir(parents=True, exist_ok=True)
out = dst / f"infradesk-{time.strftime('%Y%m%d-%H%M%S')}.db"
with sqlite3.connect(src) as a, sqlite3.connect(out) as b: a.backup(b)
print(out)
