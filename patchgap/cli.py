"""PatchGap command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import adapters
from .assets import load_assets
from .intel import Intel
from .scanners import ScannerError, fetch_snyk_issues, import_scan
from .workspace import SAMPLE, Workspace, load_events


def _table(rows: list[list[Any]], head: list[str]) -> None:
    rows = [[str(c) for c in r] for r in rows]
    widths = [max(len(h), *(len(r[i]) for r in rows)) if rows else len(h) for i, h in enumerate(head)]
    print("  ".join(h.ljust(w) for h, w in zip(head, widths)))
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print("  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip())


def _json(o: Any) -> None:
    print(json.dumps(o, indent=2))


def _summary(ws: Workspace) -> None:
    s = ws.summary()
    src = ", ".join(f"{k} {v}" for k, v in sorted(s["scanners"].items()))
    print(f"Findings      {s['findings']} unique from {s['raw_findings']} reports ({s['multi_scanner']} multi-scanner, {s['kev']} CISA KEV)")
    print(f"Scanners      {src or 'none'}")
    print(f"Patch gaps    {s['gaps_open']} open: {s['covered']} covered, {s['uncovered']} uncovered; {s['gaps_closed']} closed")
    print(f"Rules         {s['rules_validated']}/{s['rules']} validated, {s['controls']} compensating controls")
    if ws.replay_summary:
        r = ws.replay_summary
        print(f"Replay        {r['events']} events, {r['hits']} flagged as possible earlier exploitation")


def _gaps(ws: Workspace, limit: int = 0) -> None:
    gs = ws.sorted_gaps()
    gs = gs[:limit] if limit else gs
    _table([[g["id"], g["cve"], g["asset"], g["priority"]["tier"], g["owner"], g["deadline"][:10], g["status"],
             g["coverage"], len(g["hits"])] for g in gs],
           ["GAP", "CVE", "ASSET", "TIER", "OWNER", "DUE", "STATUS", "COVERAGE", "HITS"])


def _gap(g: dict[str, Any]) -> None:
    i = g["intel"]
    print(f"{g['id']}  {g['cve']} on {g['asset']}  [{g['status']}]")
    print(f"  {g['title']}")
    print(f"  Package    {g['package']} {g['version']} -> {g['fixed_version'] or 'no fix'}")
    print(f"  Reported   {', '.join(g['scanners'])}")
    epss = f"{i['epss']:.3f}" if i["epss"] is not None else "n/a"
    print(f"  Risk       {g['priority']['tier']} ({g['priority']['score']})  KEV={'yes' if i['kev'] else 'no'}  EPSS={epss}  {g['exposure']}")
    print(f"  Owner      {g['owner']}  due {g['deadline'][:10]}")
    print(f"  Blocker    {g['blocker']}")
    print(f"  Coverage   {g['coverage']}" + (f" - {g['coverage_reason']}" if g["coverage_reason"] else ""))
    for r in g["rules"]:
        v = r["validation"] or {}
        fm = "/".join(f for f in ("sigma", "kql", "spl", "falco") if r["formats"].get(f))
        print(f"  Rule       {r['id']} {r['status']:<9} {r['title']}")
        if v:
            print(f"             detected {v['detected']}/{v['attacks']}, false positives {v['false_positives']}/{v['benign']}  [{fm}]")
    for c in g["controls"]:
        print(f"  Control    {c['id']} {c['kind']:<9} {c['status']:<8} {c['title']}")
    for h in g["hits"][:5]:
        print(f"  Hit        {h['time']} from {h['source_ip']}")


def _run_scan(a: argparse.Namespace):
    if a.scanner == "snyk" and a.mode == "api":
        return fetch_snyk_issues(a.target, a.asset, a.project or "")
    ad = adapters.get(a.scanner)
    if ad.run is None:
        raise ScannerError(f"{a.scanner} is import-only; use 'patchgap import'")
    if a.mode not in ad.modes:
        raise ScannerError(f"{a.scanner} modes: {', '.join(ad.modes)}")
    kw: dict[str, Any] = {}
    if a.scanner == "snyk":
        kw = {"severity": a.severity or "", "file": a.file or "", "all_projects": a.all_projects}
    elif a.scanner == "trivy":
        kw = {"scanners": a.scanners, "severity": a.severity or ""}
    return ad.run(a.mode, a.target, a.asset, **kw)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="patchgap", description="Cover the window between finding a serious vulnerability and patching it.")
    p.add_argument("--home", help="Workspace directory (default .patchgap or $PATCHGAP_HOME)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("demo", help="Load the bundled sample dataset and run the full workflow")
    sub.add_parser("status", help="Show a workspace summary")
    sub.add_parser("integrations", help="List scanner adapters and whether they are ready")

    s = sub.add_parser("assets", help="Load an asset inventory JSON file")
    s.add_argument("file")

    s = sub.add_parser("scan", help="Run a scanner live")
    s.add_argument("scanner", choices=[n for n, a in adapters.REGISTRY.items() if a.run])
    s.add_argument("mode", help="snyk: test|code|container|api; trivy: fs|image|config|rootfs|repo; grype: dir|image|sbom; "
                                "osv-scanner: source|image|archive; gitleaks: dir|git; checkov: dir|file")
    s.add_argument("target", help="Path, image, or Snyk org ID for 'snyk api'")
    s.add_argument("--asset", required=True)
    s.add_argument("--severity")
    s.add_argument("--scanners", default="vuln,misconfig,secret", help="Trivy scanners")
    s.add_argument("--file", help="Snyk --file")
    s.add_argument("--all-projects", action="store_true")
    s.add_argument("--project", help="Snyk project ID for 'snyk api'")
    s.add_argument("--rescan", action="store_true", help="Treat as a rescan and close fixed gaps")

    s = sub.add_parser("import", help="Import a saved scanner report")
    s.add_argument("files", nargs="+")
    s.add_argument("--asset", required=True)
    s.add_argument("--format", default="auto", choices=["auto", *adapters.REGISTRY])

    s = sub.add_parser("rescan", help="Import fresh reports and close gaps whose CVE is gone")
    s.add_argument("files", nargs="*")
    s.add_argument("--asset")
    s.add_argument("--sample", action="store_true", help="Use the bundled follow-up scans")

    s = sub.add_parser("findings", help="List merged findings")
    s.add_argument("--scanner")
    s.add_argument("--kind")
    s.add_argument("--limit", type=int, default=25)
    s.add_argument("--json", action="store_true")

    s = sub.add_parser("open", help="Open patch gaps for serious, blocked CVEs")
    s.add_argument("--cve", action="append")
    s.add_argument("--include-patchable", action="store_true")

    s = sub.add_parser("gaps", help="List patch gaps")
    s.add_argument("--json", action="store_true")

    s = sub.add_parser("gap", help="Show or update one patch gap")
    s.add_argument("ref")
    s.add_argument("--owner")
    s.add_argument("--deadline")
    s.add_argument("--rule", choices=["sigma", "kql", "spl", "falco"])
    s.add_argument("--accept", metavar="CONTROL_ID")
    s.add_argument("--json", action="store_true")

    s = sub.add_parser("validate", help="Test rules against attack-like and benign events")
    s.add_argument("ref", nargs="?")

    s = sub.add_parser("replay", help="Replay historical logs through validated rules")
    s.add_argument("logs", nargs="?", help="JSONL log file (default: bundled sample history)")

    s = sub.add_parser("export", help="Write the report, validated rules and controls")
    s.add_argument("dir", nargs="?", default="patchgap-export")

    s = sub.add_parser("tickets", help="Export owner tickets for Jira or GitHub Issues")
    s.add_argument("system", choices=["jira", "github"])
    s.add_argument("--out", default="patchgap-export/tickets")
    s.add_argument("--push", metavar="OWNER/REPO", help="Actually create GitHub issues (needs GITHUB_TOKEN)")

    s = sub.add_parser("intel", help="Show or refresh CISA KEV and EPSS data")
    s.add_argument("action", choices=["show", "refresh"], nargs="?", default="show")

    sub.add_parser("audit", help="Show and verify the audit trail")

    s = sub.add_parser("bench", help="Run the benchmark")
    s.add_argument("--runs", type=int, default=3)
    s.add_argument("--json", action="store_true")

    s = sub.add_parser("agent", help="Ask the built-in analyst agent")
    s.add_argument("--ask")
    s.add_argument("--interactive", action="store_true")
    s.add_argument("--offline", action="store_true")
    s.add_argument("--json", action="store_true")

    s = sub.add_parser("mcp", help="Run the local MCP server over stdio")
    s.add_argument("--read-only", action="store_true", help="Expose only read-only tools")
    s.add_argument("--allow-root", action="append", default=[], help="Restrict imports and path scans to this folder")

    s = sub.add_parser("ui", help="Start the local dashboard")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8470)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    if a.cmd != "mcp":
        for stream in (sys.stdout, sys.stderr):
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(errors="replace")
    try:
        return _main(a)
    except (ScannerError, KeyError, ValueError, RuntimeError, OSError) as e:
        print(f"error: {e.args[0] if isinstance(e, KeyError) else e}", file=sys.stderr)
        return 2


def _main(a: argparse.Namespace) -> int:
    if a.cmd == "bench":
        from .bench import run_benchmark
        b = run_benchmark(a.runs)
        if a.json:
            _json(b)
            return 0
        print(f"PatchGap benchmark ({b['runs']} runs)")
        print(f"  Templates validated   {b['validated']}/{b['templates']}")
        print(f"  Detection rate        {b['detection_rate']:.1%} ({b['detected']}/{b['attacks']} attack-like events)")
        print(f"  False positives       {b['false_positives']}/{b['benign']} benign events")
        print(f"  Rule build+validate   p50 {b['build_ms_p50']} ms, p95 {b['build_ms_p95']} ms")
        print(f"  Full sample pipeline  {b['pipeline_ms']} ms")
        print(f"  Replay                {b['replay_events']} events in {b['replay_ms']} ms ({b['evaluations_per_sec']:,} rule evaluations/s)")
        print(f"  Audit chain           {'VERIFIED' if b['audit_ok'] else 'BROKEN'} ({b['audit_entries']} entries)")
        return 0
    if a.cmd == "mcp":
        from .mcp_server import serve as serve_mcp
        try:
            serve_mcp(a.home, a.read_only, a.allow_root)
        except KeyboardInterrupt:
            pass
        return 0
    if a.cmd == "ui":
        from .ui import serve
        serve(a.host, a.port, a.home)
        return 0

    ws = Workspace(a.home)
    c = a.cmd
    if c == "demo":
        ws.load_sample()
        _summary(ws)
        print()
        _gaps(ws, 10)
    elif c == "status":
        _summary(ws)
    elif c == "integrations":
        _table([[s["name"], s["purpose"], ",".join(s["modes"]) or "import",
                 "ready" if s["ready"] else ("import only" if not s["live"] else
                 (("needs snyk auth or SNYK_TOKEN" if s["name"] == "snyk" else f"needs {s['token_env']}") if s["installed"] and s["token_env"] else "CLI not installed"))]
                for s in (x.status() for x in adapters.REGISTRY.values())], ["SCANNER", "PURPOSE", "MODES", "STATE"])
    elif c == "assets":
        ws.set_assets(load_assets(a.file))
        print(f"Loaded {len(ws.assets)} assets")
    elif c == "scan":
        r = _run_scan(a)
        if a.rescan:
            _json(ws.rescan([r]))
        else:
            ws.ingest(r)
            print(f"{r.scanner}: {len(r.findings)} findings on {r.asset}")
    elif c == "import":
        for f in a.files:
            r = import_scan(f, a.asset, a.format)
            ws.ingest(r)
            print(f"{r.scanner}: {len(r.findings)} findings from {f}")
    elif c == "rescan":
        if a.sample:
            res = ws.sample_rescan()
        else:
            if not a.files or not a.asset:
                raise ValueError("rescan needs report files and --asset, or --sample")
            res = ws.rescan([import_scan(f, a.asset) for f in a.files])
        for k, label in (("closed", "Closed"), ("still_open", "Still open"), ("partial", "Partially rescanned")):
            print(f"{label}: {len(res[k])}")
            for gid in res[k]:
                g = ws.gaps[gid]
                print(f"  {gid} {g['cve']} on {g['asset']}")
    elif c == "findings":
        fs = [f for f in ws.enriched() if (not a.scanner or any(a.scanner in s for s in f["scanners"]))
              and (not a.kind or f["kind"] == a.kind)][: a.limit]
        if a.json:
            _json(fs)
        else:
            _table([[f["vuln_id"], f["severity"], f["asset"], (f["package"].split(":")[-1] or f["location"])[-34:],
                     "yes" if f["intel"]["kev"] else "-", f"{f['intel']['epss']:.2f}" if f["intel"]["epss"] is not None else "-",
                     ",".join(f["scanners"])] for f in fs], ["ID", "SEVERITY", "ASSET", "PACKAGE", "KEV", "EPSS", "SCANNERS"])
    elif c == "open":
        gs = ws.open_gaps(a.include_patchable, a.cve)
        print(f"Opened {len(gs)} patch gaps")
    elif c == "gaps":
        _json(ws.sorted_gaps()) if a.json else _gaps(ws)
    elif c == "gap":
        g = ws.gap(a.ref)
        if a.owner or a.deadline:
            ws.update_gap(g["id"], a.owner or "", a.deadline or "")
        if a.accept:
            ws.set_control(g["id"], a.accept, "accepted")
        if a.rule:
            for r in g["rules"]:
                print(r["formats"].get(a.rule) or f"# {r['id']}: no {a.rule} output")
        elif a.json:
            _json(g)
        else:
            _gap(g)
    elif c == "validate":
        rs = ws.validate_all(a.ref)
        _table([[r["rule"], r["gap"], "validated" if r["passed"] else "FAILED", f"{r['detected']}/{r['attacks']}",
                 f"{r['false_positives']}/{r['benign']}", r["title"][:60]] for r in rs],
               ["RULE", "GAP", "RESULT", "DETECTED", "FALSE POS", "TITLE"])
        print(f"{sum(r['passed'] for r in rs)}/{len(rs)} rules validated")
    elif c == "replay":
        path = a.logs or SAMPLE / "logs" / "history.jsonl"
        r = ws.replay(load_events(path), Path(path).name)
        print(f"Replayed {r['events']} events through {r['rules']} validated rules: {r['hits']} flagged events")
        _table([[x["gap"], x["cve"], x["asset"], x["events"], x["hits"]] for x in r["per_gap"] if x["hits"]],
               ["GAP", "CVE", "ASSET", "EVENTS", "HITS"])
    elif c == "export":
        r = ws.export(a.dir)
        print(f"Wrote {len(r['files'])} files to {r['dir']}")
    elif c == "tickets":
        from .tickets import export_tickets, push_github
        if a.push:
            if a.system != "github":
                raise ValueError("--push is only supported for github")
            urls = push_github(ws.sorted_gaps(), a.push)
            ws.log("tickets.pushed", a.push, f"{len(urls)} issues created", "operator")
            print("\n".join(urls) or "No new issues")
        else:
            path = export_tickets(ws.sorted_gaps(), a.system, a.out)
            ws.log("tickets.exported", a.system, str(path))
            print(f"Wrote {path}")
    elif c == "intel":
        if a.action == "refresh":
            ws.intel = Intel.refresh(ws.home / "intel.json.gz")
            ws.log("intel.refreshed", "intel", f"KEV {ws.intel.meta['kev_version']}")
        m = ws.intel.meta
        print(f"CISA KEV {m['kev_version']} ({len(ws.intel.kev)} CVEs), EPSS {m['epss_date']} ({len(ws.intel.epss)} scores) [{m['source']}]")
    elif c == "audit":
        for e in ws.audit[-15:]:
            print(f"{e['seq']:>4} {e['time']} {e['action']:<17} {e['subject']:<16} {e['detail']}")
        ok = ws.verify_audit()
        print(f"Audit chain {'VERIFIED' if ok else 'BROKEN'} ({len(ws.audit)} entries)")
        return 0 if ok else 1
    elif c == "agent":
        from .agent import AgentConfig, PatchGapAgent
        if not ws.findings:
            ws.load_sample()
        ag = PatchGapAgent(ws, AgentConfig() if a.offline else AgentConfig.from_env())

        def one(q: str) -> None:
            r = ag.ask(q)
            if a.json:
                _json(r.to_dict())
                return
            print(f"[{r.mode} · {r.model}]")
            for t in r.tool_calls:
                print(f"  -> tool {t.name}({json.dumps(t.arguments)}): {t.summary}")
            print()
            print(r.answer)

        if a.ask:
            one(a.ask)
        elif a.interactive:
            while True:
                try:
                    q = input("patchgap> ").strip()
                except EOFError:
                    break
                if q in ("exit", "quit", ""):
                    break
                one(q)
        else:
            raise ValueError("use --ask QUESTION or --interactive")
    ws.save()
    return 0
