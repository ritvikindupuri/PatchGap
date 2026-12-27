"""Print or merge the PatchGap MCP client configuration. Used by setup-windows.ps1."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from patchgap.platform_compat import read_text  # noqa: E402


def config_path(client: str) -> Path:
    home = Path.home()
    appdata = Path(os.environ.get("APPDATA") or home / "AppData" / "Roaming")
    return {"claude": appdata / "Claude" / "claude_desktop_config.json",
            "cursor": home / ".cursor" / "mcp.json",
            "vscode": appdata / "Code" / "User" / "mcp.json"}[client]


def entry(client: str, python: str, workspace: str, read_only: bool = False) -> tuple[str, dict]:
    args = ["-m", "patchgap.mcp_server", "--home", workspace] + (["--read-only"] if read_only else [])
    if client == "vscode":
        return "servers", {"type": "stdio", "command": python, "args": args}
    return "mcpServers", {"command": python, "args": args}


def merge(path: Path, key: str, server: dict, force: bool = False) -> Path | None:
    """Add the patchgap entry to a client config, keeping everything else. Returns the backup path, if any."""
    data: dict = {}
    backup = None
    if path.exists():
        text = read_text(path)
        try:
            data = json.loads(text) if text.strip() else {}
        except json.JSONDecodeError as e:
            raise SystemExit(f"{path} is not plain JSON ({e}); add the entry by hand.")
        if not isinstance(data, dict) or not isinstance(data.get(key, {}), dict):
            raise SystemExit(f"{path} has an unexpected layout; add the entry by hand.")
        if "patchgap" in data.get(key, {}) and not force:
            raise SystemExit(f"{path} already has a patchgap entry. Re-run with -Force to replace it.")
        backup = path.with_name(f"{path.name}.{datetime.now():%Y%m%d-%H%M%S}.bak")
        shutil.copy2(path, backup)
    data.setdefault(key, {})["patchgap"] = server
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)
    return backup


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--client", choices=["claude", "cursor", "vscode"], default="claude")
    p.add_argument("--python", default=sys.executable)
    p.add_argument("--workspace", required=True)
    p.add_argument("--read-only", action="store_true")
    p.add_argument("--write", action="store_true")
    p.add_argument("--force", action="store_true")
    p.add_argument("--config")
    a = p.parse_args(argv)
    key, server = entry(a.client, a.python, a.workspace, a.read_only)
    path = Path(a.config) if a.config else config_path(a.client)
    print(f"\n{a.client} configuration for {path}:")
    print(json.dumps({key: {"patchgap": server}}, indent=2))
    if a.write:
        backup = merge(path, key, server, a.force)
        print(f"Wrote {path}" + (f" (backup saved to {backup})" if backup else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
