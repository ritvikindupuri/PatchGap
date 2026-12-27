"""Local dashboard server: static React bundle plus a JSON API."""

from __future__ import annotations

import io
import json
import mimetypes
import tempfile
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from .agent import AgentConfig, PatchGapAgent
from .scanners import ScannerError, import_scan
from .tickets import export_tickets
from .workspace import SAMPLE, Workspace, load_events

STATIC = Path(__file__).resolve().parent / "ui_static"
# Fixed types, because the Windows registry can map .js to text/plain.
_MIME = {".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml",
         ".png": "image/png", ".woff2": "font/woff2", ".woff": "font/woff", ".json": "application/json", ".ico": "image/x-icon"}


class State:
    def __init__(self, home: str | None = None) -> None:
        self.ws = Workspace(home)
        if not self.ws.findings:
            self.ws.load_sample()
            self.ws.save()
        self.bench: dict[str, Any] | None = None

    def snapshot(self) -> dict[str, Any]:
        ws = self.ws
        cfg = AgentConfig.from_env()
        return {"dataset": ws.dataset, "summary": ws.summary(), "gaps": ws.sorted_gaps(), "findings": ws.enriched(),
                "assets": [a.to_dict() for a in ws.assets.values()], "scans": ws.scans[-50:],
                "replay": ws.replay_summary, "audit": ws.audit[-100:][::-1], "audit_ok": ws.verify_audit(),
                "integrations": ws.integrations(), "agent": {"mode": cfg.provider, "model": cfg.model}, "bench": self.bench}


def create_server(host: str = "127.0.0.1", port: int = 8470, home: str | None = None) -> tuple[ThreadingHTTPServer, State]:
    st = State(home)

    class H(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def _send(self, body: bytes, ctype: str, code: int = 200, extra: dict[str, str] | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, o: Any, code: int = 200) -> None:
            self._send(json.dumps(o).encode(), "application/json", code)

        def _local(self) -> bool:
            h = (self.headers.get("Host") or "").rsplit(":", 1)[0]
            return host not in ("127.0.0.1", "localhost") or h in ("127.0.0.1", "localhost")

        def do_GET(self) -> None:
            if not self._local():
                return self._json({"error": "forbidden"}, 403)
            path = urlparse(self.path).path
            ws = st.ws
            if path == "/api/state":
                with ws.lock:
                    return self._json(st.snapshot())
            if path == "/api/export":
                with ws.lock, tempfile.TemporaryDirectory() as t:
                    ws.export(t)
                    export_tickets(ws.sorted_gaps(), "jira", Path(t) / "tickets")
                    export_tickets(ws.sorted_gaps(), "github", Path(t) / "tickets")
                    ws.save()
                    buf = io.BytesIO()
                    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                        for f in sorted(Path(t).rglob("*")):
                            if f.is_file():
                                z.write(f, f.relative_to(t).as_posix())
                return self._send(buf.getvalue(), "application/zip", extra={"Content-Disposition": 'attachment; filename="patchgap-export.zip"'})
            if path.startswith("/api/"):
                return self._json({"error": "not found"}, 404)
            f = (STATIC / unquote(path).lstrip("/")).resolve()
            if not f.is_relative_to(STATIC) or not f.is_file():
                f = STATIC / "index.html"
            if not f.exists():
                return self._json({"error": "dashboard bundle missing"}, 500)
            self._send(f.read_bytes(), _MIME.get(f.suffix.lower()) or mimetypes.guess_type(f.name)[0] or "application/octet-stream")

        def do_POST(self) -> None:
            if not self._local() or not (self.headers.get("Content-Type") or "").startswith("application/json"):
                return self._json({"error": "forbidden"}, 403)
            n = int(self.headers.get("Content-Length") or 0)
            if n > 50_000_000:
                return self._json({"error": "too large"}, 413)
            path = urlparse(self.path).path
            ws = st.ws
            try:
                b = json.loads(self.rfile.read(n) or b"{}")
                with ws.lock:
                    out = self._route(path, b)
                    ws.save()
                self._json(out)
            except (ScannerError, KeyError, ValueError, TypeError) as e:
                self._json({"error": str(e)}, 400)

        def _route(self, path: str, b: dict[str, Any]) -> Any:
            ws = st.ws
            if path == "/api/validate":
                return {"results": ws.validate_all(b.get("gap"))}
            if path == "/api/replay":
                events = b.get("events")
                if events is None:
                    return ws.replay(load_events(SAMPLE / "logs" / "history.jsonl"), "sample history")
                return ws.replay(events, str(b.get("name") or "uploaded logs"))
            if path == "/api/rescan":
                if b.get("sample"):
                    return ws.sample_rescan()
                return ws.rescan(self._uploads(b))
            if path == "/api/import":
                scans = self._uploads(b)
                for s in scans:
                    ws.ingest(s)
                opened = ws.open_gaps()
                for g in opened:
                    ws.validate_all(g["id"])
                return {"imported": sum(len(s.findings) for s in scans), "opened": len(opened)}
            if path == "/api/control":
                return ws.set_control(b["gap"], b["control"], b["status"])
            if path == "/api/gap":
                return ws.update_gap(b["gap"], b.get("owner", ""), b.get("deadline", ""))
            if path == "/api/reset":
                ws.load_sample()
                return {"ok": True}
            if path == "/api/bench":
                from .bench import run_benchmark
                st.bench = run_benchmark(int(b.get("runs", 1)))
                return st.bench
            if path == "/api/agent":
                q = str(b.get("question", "")).strip()
                if not q:
                    raise ValueError("question is required")
                return PatchGapAgent(ws).ask(q).to_dict()
            raise KeyError("not found")

        def _uploads(self, b: dict[str, Any]) -> list[Any]:
            asset = str(b.get("asset", "")).strip()
            files = b.get("files") or []
            if not asset or not files:
                raise ValueError("asset and files are required")
            out = []
            with tempfile.TemporaryDirectory() as t:
                for f in files:
                    p = Path(t) / (Path(str(f.get("name", "scan.json"))).name or "scan.json")
                    p.write_text(json.dumps(f["content"]), encoding="utf-8")
                    out.append(import_scan(p, asset))
            return out

    return ThreadingHTTPServer((host, port), H), st


def serve(host: str = "127.0.0.1", port: int = 8470, home: str | None = None) -> None:
    srv, _ = create_server(host, port, home)
    print(f"PatchGap dashboard on http://{host}:{port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
