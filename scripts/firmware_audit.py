"""Shared host paths and subprocess helpers."""
import json
from pathlib import Path
import subprocess
ROOT=Path(__file__).resolve().parents[1]

def write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2, default=lambda x: {"hex": x.hex()} if isinstance(x, bytes) else str(x)) + "\n")


def run(*args):
    cp = subprocess.run([str(a) for a in args], capture_output=True, text=True)
    if cp.returncode:
        raise RuntimeError(f"{args[0]} failed ({cp.returncode}):\n{cp.stdout}\n{cp.stderr}")
    return cp.stdout + cp.stderr
