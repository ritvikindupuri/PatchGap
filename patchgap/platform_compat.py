"""Small helpers that keep PatchGap working the same on Windows, macOS and Linux."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

WINDOWS = sys.platform == "win32"
_BATCH_UNSAFE = re.compile(r'[&|<>^%!"\r\n]')
_BAD_NAME = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def find_binary(name: str, env_var: str = "") -> str | None:
    """Locate a scanner executable, honoring an override and Windows extensions such as .exe and .cmd."""
    override = os.environ.get(env_var, "").strip() if env_var else ""
    if override:
        if WINDOWS and not Path(override).suffix:
            return shutil.which(override) or override
        return override
    found = shutil.which(name)
    if found or not WINDOWS:
        return found
    for ext in (".exe", ".cmd", ".bat"):
        found = shutil.which(name + ext)
        if found:
            return found
    return None


def check_command(cmd: list[str]) -> None:
    """Windows runs .cmd and .bat wrappers through cmd.exe, which re-parses their arguments."""
    if cmd and cmd[0].lower().endswith((".cmd", ".bat")):
        for arg in cmd[1:]:
            if _BATCH_UNSAFE.search(arg):
                raise ValueError(f"Refusing to pass {arg!r} to the batch wrapper {cmd[0]}; use the scanner's .exe instead")


def run_quiet(cmd: list[str], timeout: float, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    """Run a scanner without a shell, without inheriting stdin, and decode its output as UTF-8."""
    check_command(cmd)
    extra = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if WINDOWS else {}
    return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=timeout, env=env, **extra)


def temp_dir(prefix: str | None = None) -> tempfile.TemporaryDirectory:
    return tempfile.TemporaryDirectory(prefix=prefix, ignore_cleanup_errors=True)


def read_text(path: str | Path) -> str:
    """Read a text file as UTF-8, also accepting the BOM and UTF-16 output that PowerShell can write."""
    raw = Path(path).read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    return raw.decode("utf-8-sig")


def safe_filename(name: str) -> str:
    return _BAD_NAME.sub("_", name).rstrip(" .") or "_"
