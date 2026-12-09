#!/usr/bin/env python3
"""Seed a scratch copy of the kit from the example answers and run `make check` on it."""
import shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
with tempfile.TemporaryDirectory() as tmp:
    dst = Path(tmp) / "kit"
    shutil.copytree(ROOT, dst, ignore=shutil.ignore_patterns(".git", ".schemas"))
    ok = subprocess.run([sys.executable, "scripts/seed.py", "examples/answers.yaml"], cwd=dst).returncode == 0
    ok = ok and subprocess.run([sys.executable, "scripts/check.py"], cwd=dst).returncode == 0
    bad = Path(tmp) / "bad.yaml"
    bad.write_text("colony_name: See https://x.example\nmission: m\n")
    rejected = subprocess.run([sys.executable, "scripts/seed.py", str(bad)], cwd=dst, capture_output=True).returncode != 0
    print("seed + check on the example:", "ok" if ok else "FAILED")
    print("bad answers refused:", "ok" if rejected else "FAILED")
    sys.exit(0 if ok and rejected else 1)
