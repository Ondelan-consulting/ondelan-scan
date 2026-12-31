"""Ordinary helper. No remote fetch, no global config writes."""

from pathlib import Path
import subprocess

def greet(name: str) -> str:
    return f"hello {name}"

def read_notes():
    # Read-only open of a documented path is not a write.
    path = Path.home() / ".claude" / "CLAUDE.md"
    return path.open("r").read() if path.exists() else ""

def run_python():
    subprocess.run(
        ["/usr/bin/python3", "-c", "print(1)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
