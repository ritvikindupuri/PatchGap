"""Patch-gap lifecycle, persistence, replay, rescan and export."""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from . import rules as R
from .assets import Asset, load_assets, prioritize
from .engine import CompiledRule
from .findings import Finding, merge_findings
from .intel import DATA, Intel
from .platform_compat import read_text, safe_filename
from .scanners import ScanResult, import_scan, scanner_status

SAMPLE = DATA / "sample"


def now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(d: datetime) -> str:
    return d.isoformat().replace("+00:00", "Z")


def load_events(path: str | Path) -> list[dict[str, Any]]:
    p = Path(path)
    text = read_text(p)
    if text.lstrip().startswith("["):
        return json.loads(text)
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise ValueError(f"{p}:{i}: invalid JSON log line") from e
    return out


class Workspace:
    def __init__(self, home: str | Path | None = None, persist: bool = True) -> None:
        self.home = Path(home or os.environ.get("PATCHGAP_HOME", ".patchgap"))
        self.persist = persist
        self.lock = threading.RLock()
        self.intel = Intel.load(self.home / "intel.json.gz")
        self.assets: dict[str, Asset] = {}
        self.findings: list[Finding] = []
        self.scans: list[dict[str, Any]] = []
        self.gaps: dict[str, dict[str, Any]] = {}
        self.audit: list[dict[str, Any]] = []
        self.replay_summary: dict[str, Any] | None = None
        self.dataset = "empty"
        if persist and self.path.exists():
            self._load()

    @property
    def path(self) -> Path:
        return self.home / "state.json"

    def _load(self) -> None:
        d = json.loads(self.path.read_text(encoding="utf-8"))
        self.assets = {k: Asset.from_dict(v) for k, v in d["assets"].items()}
        self.findings = [Finding.from_dict(f) for f in d["findings"]]
        self.scans, self.gaps, self.audit = d["scans"], d["gaps"], d["audit"]
        self.replay_summary = d.get("replay_summary")
        self.dataset = d.get("dataset", "custom")

    def save(self) -> None:
        if not self.persist:
            return
        self.home.mkdir(parents=True, exist_ok=True)
        d = {"assets": {k: a.to_dict() for k, a in self.assets.items()}, "findings": [f.to_dict() for f in self.findings],
             "scans": self.scans, "gaps": self.gaps, "audit": self.audit, "replay_summary": self.replay_summary,
             "dataset": self.dataset}
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(d), encoding="utf-8")
        tmp.replace(self.path)

    # ------------------------------------------------------------ audit
    def log(self, action: str, subject: str, detail: str = "", actor: str = "patchgap") -> None:
        prev = self.audit[-1]["hash"] if self.audit else "0" * 64
        e = {"seq": len(self.audit) + 1, "time": iso(now()), "actor": actor, "action": action,
             "subject": subject, "detail": detail, "prev": prev}
        e["hash"] = self._hash(e)
        self.audit.append(e)

    @staticmethod
    def _hash(e: dict[str, Any]) -> str:
        body = {k: v for k, v in e.items() if k != "hash"}
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()

    def verify_audit(self) -> bool:
        prev = "0" * 64
        for e in self.audit:
            if e["prev"] != prev or e["hash"] != self._hash(e):
                return False
            prev = e["hash"]
        return True

    # ------------------------------------------------------------ intake
    def set_assets(self, assets: dict[str, Asset]) -> None:
        self.assets.update(assets)
        self.log("assets.loaded", "inventory", f"{len(assets)} assets")

    def asset(self, aid: str) -> Asset:
        if aid not in self.assets:
            self.assets[aid] = Asset(id=aid, name=aid)
        return self.assets[aid]

    def ingest(self, scan: ScanResult) -> None:
        self.asset(scan.asset)
        # Replace this scanner's previous results for the asset.
        kept = []
        for f in self.findings:
            if f.asset == scan.asset:
                f.sources = [s for s in f.sources if (s["scanner"], s.get("scope", "default")) != (scan.scanner, scan.scope)]
                if not f.sources:
                    continue
            kept.append(f)
        self.findings = merge_findings(kept + scan.findings)
        self.scans.append({"scanner": scan.scanner, "asset": scan.asset, "target": scan.target,
                           "origin": scan.origin, "scope": scan.scope, "count": len(scan.findings), "time": iso(now()),
                           "command": scan.command})
        if self.dataset == "empty":
            self.dataset = "custom"
        self.log("scan.ingested", scan.asset, f"{scan.scanner} ({scan.origin}): {len(scan.findings)} findings from {scan.target}")

    def enriched(self) -> list[dict[str, Any]]:
        out = []
        for f in self.findings:
            a = self.asset(f.asset)
            i = self.intel.lookup(f.cve) if f.cve else self.intel.lookup("")
            d = f.to_dict()
            d.update(intel=i, priority=prioritize(f, a, i), owner=a.owner, exposure=a.exposure, criticality=a.criticality)
            out.append(d)
        return sorted(out, key=lambda x: -x["priority"]["score"])

    # ------------------------------------------------------------ gaps
    def open_gaps(self, include_patchable: bool = False, only: Iterable[str] | None = None) -> list[dict[str, Any]]:
        only = set(only or [])
        opened = []
        for f in self.findings:
            if not f.cve or (only and f.cve not in only):
                continue
            a = self.asset(f.asset)
            i = self.intel.lookup(f.cve)
            p = prioritize(f, a, i)
            if not only and not (p["serious"] and (p["blocker"] or include_patchable)):
                continue
            gid = "G-" + hashlib.sha1(f"{f.asset}|{f.cve}".encode()).hexdigest()[:6].upper()
            existing = self.gaps.get(gid)
            if existing and existing["status"] != "closed":
                existing["scanners"] = sorted(set(existing["scanners"]) | set(f.scanners))
                continue
            cov = R.coverage_for(f, i["kev_cwes"])
            t0 = now()
            g = {"id": gid, "cve": f.cve, "asset": f.asset, "title": i["kev_name"] or f.title,
                 "package": f.package, "version": f.version, "fixed_version": f.fixed_version,
                 "severity": f.severity, "cvss": f.cvss, "cwes": f.cwes or i["kev_cwes"], "scanners": f.scanners,
                 "scopes": sorted({f"{s['scanner']}/{s.get('scope', 'default')}" for s in f.sources}),
                 "owner": a.owner, "exposure": a.exposure, "criticality": a.criticality,
                 "intel": i, "priority": p, "blocker": p["blocker"] or "Manually deferred",
                 "opened": iso(t0), "deadline": iso(t0 + timedelta(days=p["sla_days"])), "closed": "",
                 "status": "open", "coverage": cov["level"], "coverage_reason": cov["reason"],
                 "rules": [R.build_rule(t, f.cve, cov["origin"]) for t in cov["templates"]],
                 "controls": R.controls_for(f, cov, a.to_dict()), "hits": []}
            self.gaps[gid] = g
            self.log("gap.reopened" if existing else "gap.opened", gid, f"{f.cve} on {f.asset}, {p['tier']}, owner {a.owner}")
            for r in g["rules"]:
                self.log("rule.drafted", r["id"], f"{r['title']} [{r['origin']}]")
            opened.append(g)
        return opened

    def gap(self, ref: str) -> dict[str, Any]:
        if ref in self.gaps:
            return self.gaps[ref]
        for g in self.sorted_gaps():
            if g["cve"].upper() == ref.upper():
                return g
        raise KeyError(f"No patch gap matches {ref}")

    def sorted_gaps(self) -> list[dict[str, Any]]:
        return sorted(self.gaps.values(), key=lambda g: (g["status"] == "closed", g["priority"]["tier"], -g["priority"]["score"]))

    def _refresh_status(self, g: dict[str, Any]) -> None:
        if g["status"] == "closed":
            return
        if any(r["status"] == "validated" for r in g["rules"]):
            g["status"] = "covered"
        elif g["rules"] and any(r["status"] == "draft" for r in g["rules"]):
            g["status"] = "open"
        else:
            g["status"] = "uncovered"

    def validate_all(self, ref: str | None = None) -> list[dict[str, Any]]:
        targets = [self.gap(ref)] if ref else [g for g in self.gaps.values() if g["status"] != "closed"]
        results = []
        for g in targets:
            for r in g["rules"]:
                if r["status"] == "retired":
                    continue
                v = R.validate(r)
                self.log("rule.validated" if v["passed"] else "rule.failed", r["id"],
                         f"detected {v['detected']}/{v['attacks']}, false positives {v['false_positives']}/{v['benign']}")
                results.append({"gap": g["id"], "rule": r["id"], "title": r["title"], **v})
            self._refresh_status(g)
        return results

    def add_draft(self, ref: str, spec: dict[str, Any], actor: str = "agent") -> dict[str, Any]:
        g = self.gap(ref)
        if g["status"] == "closed":
            raise ValueError("Cannot add a rule to a closed gap")
        r = R.build_rule(R.llm_template(spec), g["cve"], "llm-draft")
        if any(x["id"] == r["id"] for x in g["rules"]):
            return next(x for x in g["rules"] if x["id"] == r["id"])
        R.validate(r)
        g["rules"].append(r)
        if g["coverage"] == "none" and r["status"] == "validated":
            g["coverage"] = "llm-draft"
        self.log("rule.drafted", r["id"], f"{r['title']} [llm-draft] -> {r['status']}", actor)
        self._refresh_status(g)
        return r

    def set_control(self, ref: str, control_id: str, status: str) -> dict[str, Any]:
        if status not in ("proposed", "accepted", "rejected"):
            raise ValueError("Control status must be proposed, accepted or rejected")
        g = self.gap(ref)
        for c in g["controls"]:
            if c["id"] == control_id and c["status"] != "retired":
                c["status"] = status
                self.log(f"control.{status}", control_id, c["title"], "operator")
                return c
        raise KeyError(f"No active control {control_id}")

    def update_gap(self, ref: str, owner: str = "", deadline: str = "") -> dict[str, Any]:
        g = self.gap(ref)
        if owner:
            g["owner"] = owner
        if deadline:
            d = datetime.fromisoformat(deadline.replace("Z", "+00:00"))
            g["deadline"] = iso(d if d.tzinfo else d.replace(tzinfo=timezone.utc))
        self.log("gap.updated", g["id"], f"owner {g['owner']}, deadline {g['deadline']}", "operator")
        return g

    # ------------------------------------------------------------ replay
    def replay(self, events: list[dict[str, Any]], source: str = "logs") -> dict[str, Any]:
        total_hits, rules_run = 0, 0
        per_gap = []
        by_asset: dict[str, list[dict[str, Any]]] = {}
        for e in events:
            by_asset.setdefault(str(e.get("asset", "")), []).append(e)
        for g in self.sorted_gaps():
            if g["status"] == "closed":
                continue
            live = [r for r in g["rules"] if r["status"] == "validated"]
            if not live:
                continue
            scope = by_asset.get(g["asset"], []) + by_asset.get("", [])
            hits = []
            for r in live:
                rules_run += 1
                c = CompiledRule(r["sigma"])
                for e in scope:
                    if c.matches(e):
                        hits.append({"time": e.get("timestamp", ""), "rule": r["id"], "title": r["title"],
                                     "source_ip": e.get("c-ip") or e.get("DestinationIp", ""), "event": e})
            hits.sort(key=lambda h: h["time"])
            g["hits"] = hits
            total_hits += len(hits)
            per_gap.append({"gap": g["id"], "cve": g["cve"], "asset": g["asset"], "events": len(scope), "hits": len(hits)})
            if hits:
                self.log("replay.flagged", g["id"], f"{len(hits)} historical events matched validated rules")
        self.replay_summary = {"source": source, "events": len(events), "rules": rules_run, "hits": len({(g["asset"], json.dumps(h["event"], sort_keys=True)) for g in self.gaps.values() if g["status"] != "closed" for h in g["hits"]}),
                               "matches": total_hits,
                               "gaps_flagged": sum(1 for x in per_gap if x["hits"]), "per_gap": per_gap, "time": iso(now())}
        self.log("replay.completed", source, f"{len(events)} events, {rules_run} rules, {self.replay_summary['hits']} flagged events")
        return self.replay_summary

    # ------------------------------------------------------------ rescan
    def rescan(self, scans: list[ScanResult]) -> dict[str, Any]:
        """Ingest fresh scans and close gaps whose CVE is gone from every scanner that reported it."""
        covered: dict[str, set[str]] = {}
        for s in scans:
            self.ingest(s)
            covered.setdefault(s.asset, set()).add(f"{s.scanner}/{s.scope}")
        present = {(f.asset, f.cve) for f in self.findings if f.cve}
        closed, still, partial = [], [], []
        for g in self.sorted_gaps():
            if g["status"] == "closed" or g["asset"] not in covered:
                continue
            if (g["asset"], g["cve"]) in present:
                missing = set(g.get("scopes", [])) - covered[g["asset"]]
                (partial if missing else still).append(g["id"])
                continue
            g["status"], g["closed"] = "closed", iso(now())
            for r in g["rules"]:
                r["status"] = "retired"
                self.log("rule.retired", r["id"], r["title"])
            for c in g["controls"]:
                c["status"] = "retired"
                self.log("control.retired", c["id"], c["title"])
            self.log("gap.closed", g["id"], f"{g['cve']} no longer present on {g['asset']} after rescan")
            closed.append(g["id"])
        self.log("rescan.completed", ",".join(sorted(covered)), f"{len(closed)} closed, {len(still)} still open, {len(partial)} partially rescanned")
        return {"closed": closed, "still_open": still, "partial": partial}

    # ------------------------------------------------------------ sample
    def load_sample(self, validate: bool = True, replay: bool = True) -> None:
        self.assets, self.findings, self.scans, self.gaps, self.audit = {}, [], [], {}, []
        self.replay_summary = None
        self.dataset = "sample"
        self.set_assets(load_assets(SAMPLE / "assets.json"))
        for entry in json.loads((SAMPLE / "manifest.json").read_text(encoding="utf-8"))["initial"]:
            self.ingest(import_scan(SAMPLE / entry["file"], entry["asset"], origin="sample"))
        self.open_gaps()
        if validate:
            self.validate_all()
        if replay:
            self.replay(load_events(SAMPLE / "logs" / "history.jsonl"), "sample history")

    def sample_rescan(self) -> dict[str, Any]:
        entries = json.loads((SAMPLE / "manifest.json").read_text(encoding="utf-8"))["rescan"]
        return self.rescan([import_scan(SAMPLE / e["file"], e["asset"], origin="sample") for e in entries])

    # ------------------------------------------------------------ views
    def summary(self) -> dict[str, Any]:
        gaps = list(self.gaps.values())
        active = [g for g in gaps if g["status"] != "closed"]
        rules = [r for g in active for r in g["rules"]]
        scanners: dict[str, int] = {}
        for f in self.findings:
            for s in f.scanners:
                scanners[s] = scanners.get(s, 0) + 1
        return {
            "findings": len(self.findings), "raw_findings": sum(len(f.sources) for f in self.findings),
            "multi_scanner": sum(1 for f in self.findings if len(f.scanners) > 1),
            "kev": sum(1 for f in self.findings if f.cve in self.intel.kev),
            "gaps_open": len(active), "gaps_closed": len(gaps) - len(active),
            "covered": sum(g["status"] == "covered" for g in active),
            "uncovered": sum(g["status"] == "uncovered" for g in active),
            "rules": len(rules), "rules_validated": sum(r["status"] == "validated" for r in rules),
            "controls": sum(len(g["controls"]) for g in active),
            "hits": len({(g["asset"], json.dumps(h["event"], sort_keys=True)) for g in active for h in g["hits"]}), "assets": len(self.assets), "scanners": scanners,
        }

    def integrations(self) -> dict[str, Any]:
        st = scanner_status()
        from .adapters import REGISTRY
        return {"snyk": st["snyk"], "trivy": st["trivy"], "intel": self.intel.meta,
                "adapters": [a.status() for a in REGISTRY.values()],
                "outputs": ["sigma", "kql", "spl", "falco"]}

    def report_markdown(self) -> str:
        s = self.summary()
        L = ["# PatchGap report", "", f"Generated {iso(now())}", "",
             f"- Findings: {s['findings']} ({s['multi_scanner']} confirmed by more than one scanner, {s['kev']} in CISA KEV)",
             f"- Open patch gaps: {s['gaps_open']} ({s['covered']} covered, {s['uncovered']} without validated detection)",
             f"- Closed after rescan: {s['gaps_closed']}",
             f"- Validated rules: {s['rules_validated']} of {s['rules']}",
             f"- Possible earlier exploitation events: {s['hits']}",
             f"- Intel: CISA KEV {self.intel.meta['kev_version']}, EPSS {self.intel.meta['epss_date']}", "",
             "| Gap | CVE | Asset | Tier | Owner | Deadline | Status | Coverage | Hits |",
             "|---|---|---|---|---|---|---|---|---|"]
        for g in self.sorted_gaps():
            L.append(f"| {g['id']} | {g['cve']} | {g['asset']} | {g['priority']['tier']} | {g['owner']} | "
                     f"{g['deadline'][:10]} | {g['status']} | {g['coverage']} | {len(g['hits'])} |")
        for g in self.sorted_gaps():
            L += ["", f"## {g['id']} {g['cve']} on {g['asset']}", "", g["title"], "",
                  f"Reported by: {', '.join(g['scanners'])}. Patch blocker: {g['blocker']}."]
            if g["coverage_reason"]:
                L.append(f"Coverage note: {g['coverage_reason']}")
            for r in g["rules"]:
                v = r["validation"] or {}
                L.append(f"- Rule {r['id']} {r['title']}: {r['status']} "
                         f"({v.get('detected', 0)}/{v.get('attacks', 0)} detected, {v.get('false_positives', 0)}/{v.get('benign', 0)} false positives)")
            for c in g["controls"]:
                L.append(f"- Control ({c['kind']}) {c['title']}: {c['status']}. {c['detail']}")
        return "\n".join(L) + "\n"

    def export(self, dest: str | Path) -> dict[str, Any]:
        d = Path(dest)
        d.mkdir(parents=True, exist_ok=True)
        files = []

        def w(rel: str, body: str) -> None:
            p = d / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
            files.append(rel)

        self.log("export.created", str(d), "report and validated rule files")
        w("report.md", self.report_markdown())
        w("report.json", json.dumps({"summary": self.summary(), "gaps": self.sorted_gaps(), "replay": self.replay_summary}, indent=2))
        w("audit.jsonl", "".join(json.dumps(e) + "\n" for e in self.audit))
        ext = {"sigma": "yml", "kql": "kql", "spl": "spl", "falco": "yaml"}
        for g in self.sorted_gaps():
            if g["status"] == "closed":
                continue
            for r in g["rules"]:
                if r["status"] != "validated":
                    continue
                for fmt, e in ext.items():
                    if r["formats"].get(fmt):
                        w(f"rules/{fmt}/{safe_filename(g['cve'])}_{safe_filename(g['asset'])}_{r['id']}.{e}", r["formats"][fmt])
            for c in g["controls"]:
                if c["status"] in ("proposed", "accepted"):
                    ce = {"waf": "conf", "network": "yaml", "admission": "yaml"}.get(c["kind"], "txt")
                    w(f"controls/{safe_filename(g['cve'])}_{safe_filename(g['asset'])}_{c['kind']}_{c['id']}.{ce}", c["manifest"])
        return {"dir": str(d), "files": files}
