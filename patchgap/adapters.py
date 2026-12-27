"""Pluggable scanner adapters.

Register a new scanner with `register(Adapter(...))` and it becomes available to
`patchgap scan`, `patchgap import` and the dashboard's integrations list.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import scanners as S
from .findings import Finding, find_cve, merge_findings, norm_severity
from .scanners import ScannerError, ScanResult, _cwes, _f, _src


@dataclass
class Adapter:
    name: str
    label: str
    purpose: str
    detect: Callable[[Any], bool]
    parse: Callable[[Any, str], list[Finding]]
    run: Callable[..., ScanResult] | None = None
    modes: list[str] = field(default_factory=list)
    binary: str = ""
    needs_token: str = ""

    def status(self) -> dict[str, Any]:
        cli = bool(self.binary and (os.environ.get(_env(self.binary)) or shutil.which(self.binary)))
        token = bool(os.environ.get(self.needs_token, "").strip()) if self.needs_token else True
        auth = ""
        if self.name == "snyk" and cli:
            auth = S.snyk_auth_mode()
            token = bool(auth)
        return {"name": self.name, "label": self.label, "purpose": self.purpose, "modes": self.modes,
                "live": self.run is not None, "installed": cli, "token_env": self.needs_token, "auth": auth,
                "ready": self.run is not None and cli and token}


def _env(binary: str) -> str:
    return f"PATCHGAP_{binary.upper().replace('-', '_')}_BIN"


REGISTRY: dict[str, Adapter] = {}


def register(a: Adapter) -> Adapter:
    REGISTRY[a.name] = a
    return a


def get(name: str) -> Adapter:
    if name not in REGISTRY:
        raise ScannerError(f"Unknown scanner {name}; available: {', '.join(REGISTRY)}")
    return REGISTRY[name]


def detect(data: Any) -> Adapter:
    for a in REGISTRY.values():
        if a.detect(data):
            return a
    raise ScannerError(f"Could not detect scan format; expected one of: {', '.join(REGISTRY)}")


def _cli(name: str, binary: str, mode: str, target: str, asset: str, build: Callable[[str, str], list[str]],
         ok: tuple[int, ...], parse: Callable[[Any, str], list[Finding]], scope: str = "default",
         timeout: int = 900, env: dict[str, str] | None = None, stdout: bool = False) -> ScanResult:
    path = os.environ.get(_env(binary)) or shutil.which(binary)
    if not path:
        raise ScannerError(f"{binary} CLI not found on PATH (or set {_env(binary)})")
    with tempfile.TemporaryDirectory(prefix=f"patchgap-{name}-") as tmp:
        out = os.path.join(tmp, "out.json")
        cmd = build(path, out)
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=dict(os.environ, **(env or {})))
        if proc.returncode not in ok:
            raise ScannerError(f"{binary} exited with code {proc.returncode}: {(proc.stderr or proc.stdout)[-400:]}")
        raw = proc.stdout if stdout else (Path(out).read_text(encoding="utf-8") if os.path.exists(out) else "")
        if not raw.strip():
            raise ScannerError(f"{binary} produced no output")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as e:
            raise ScannerError(f"{binary} output was not valid JSON") from e
    return ScanResult(name, asset, target, parse(data, asset), ["<tmp>" if c == out else c for c in cmd], "live", scope)


# ---------------------------------------------------------------- Grype

def _grype_package(art: dict[str, Any]) -> str:
    if art.get("type") in ("deb", "rpm", "apk"):
        for u in art.get("upstreams") or []:
            if u.get("name"):
                return str(u["name"])
    return str(art.get("name", ""))


def parse_grype(data: Any, asset: str) -> list[Finding]:
    out = []
    for m in data.get("matches") or []:
        v, art = m.get("vulnerability") or {}, m.get("artifact") or {}
        rel = m.get("relatedVulnerabilities") or []
        vid = str(v.get("id", ""))
        cve = find_cve(vid, [r.get("id") for r in rel])
        scores = [_f((c.get("metrics") or {}).get("baseScore")) for x in [v, *rel] for c in x.get("cvss") or []
                  if str(c.get("version", "")).startswith(("3", "4"))]
        scores = [s for s in scores if s is not None]
        cvss = max(scores) if scores else None
        cwes = _cwes(c.get("cwe") if isinstance(c, dict) else c for x in [v, *rel] for c in x.get("cwes") or [])
        loc = ((art.get("locations") or [{}])[0]).get("path", "")
        sev = "low" if str(v.get("severity", "")).lower() == "negligible" else norm_severity(v.get("severity"), cvss)
        desc = str(v.get("description") or "")
        ghsa = next((str(x) for x in [vid, *(r.get("id") for r in rel)] if str(x).startswith("GHSA-")), "")
        out.append(Finding(vuln_id=cve or ghsa or vid, cve=cve, title=(desc.split(". ")[0] or vid)[:160], severity=sev, cvss=cvss,
                           asset=asset, package=_grype_package(art), version=str(art.get("version", "")),
                           fixed_version=", ".join((v.get("fix") or {}).get("versions") or []), cwes=cwes,
                           location=loc, description=desc[:600], sources=_src("grype", vid, loc)))
    return merge_findings(out)


def run_grype(mode: str, target: str, asset: str, **_: Any) -> ScanResult:
    src = {"dir": f"dir:{target}", "image": target, "sbom": f"sbom:{target}"}[mode]
    return _cli("grype", "grype", mode, target, asset, lambda b, o: [b, src, "-o", "json", "--file", o, "-q"],
                (0,), parse_grype, "image" if mode == "image" else "default", env={"GRYPE_CHECK_FOR_APP_UPDATE": "false"})


# ---------------------------------------------------------------- OSV-Scanner

def parse_osv(data: Any, asset: str) -> list[Finding]:
    out = []
    for res in data.get("results") or []:
        src = str((res.get("source") or {}).get("path", ""))
        for p in res.get("packages") or []:
            pkg = p.get("package") or {}
            vulns = {v.get("id"): v for v in p.get("vulnerabilities") or []}
            groups = p.get("groups") or [{"ids": [i], "aliases": [i, *(v.get("aliases") or [])]} for i, v in vulns.items()]
            for g in groups:
                ids = g.get("ids") or []
                v = next((vulns[i] for i in ids if i in vulns), {})
                vid = str(v.get("id") or (ids[0] if ids else ""))
                cve = find_cve(g.get("aliases"), v.get("aliases"), v.get("upstream"), vid)
                db = v.get("database_specific") or {}
                cvss = _f(g.get("max_severity"))
                fixed = []
                eco = str(pkg.get("ecosystem") or "")
                for aff in v.get("affected") or []:
                    ap = aff.get("package") or {}
                    if ap.get("name") != pkg.get("name"):
                        continue
                    # Distro advisories list several releases; only this release's fix applies.
                    aeco = str(ap.get("ecosystem") or "")
                    if eco and aeco and aeco != eco:
                        continue
                    for rg in aff.get("ranges") or []:
                        fixed += [e["fixed"] for e in rg.get("events") or [] if "fixed" in e]
                ghsa = next((str(x) for x in [vid, *(g.get("aliases") or []), *(v.get("aliases") or [])]
                             if str(x).startswith("GHSA-")), "")
                out.append(Finding(vuln_id=cve or ghsa or vid, cve=cve, title=str(v.get("summary") or vid)[:200],
                                   severity=norm_severity(db.get("severity"), cvss), cvss=cvss, asset=asset,
                                   package=str(pkg.get("name", "")), version=str(pkg.get("version", "")),
                                   fixed_version=", ".join(dict.fromkeys(fixed)), cwes=_cwes(db.get("cwe_ids")),
                                   location=src, description=str(v.get("details", ""))[:600],
                                   sources=_src("osv-scanner", vid, src)))
    return merge_findings(out)


def run_osv(mode: str, target: str, asset: str, **_: Any) -> ScanResult:
    def build(b: str, o: str) -> list[str]:
        cmd = "image" if mode == "archive" else mode
        base = [b, "scan", cmd, "--format", "json", "--output-file", o, "--verbosity", "error"]
        extra = ["--recursive"] if mode == "source" else ["--archive"] if mode == "archive" else []
        return base + extra + [target]
    return _cli("osv-scanner", "osv-scanner", mode, target, asset, build, (0, 1), parse_osv,
                "default" if mode == "source" else "image")


# ---------------------------------------------------------------- Gitleaks

def parse_gitleaks(data: Any, asset: str) -> list[Finding]:
    out = []
    for s in data or []:
        rid = str(s.get("RuleID", "secret"))
        loc = f"{s.get('File', '')}:{s.get('StartLine', '')}"
        # Secret and Match are intentionally dropped.
        out.append(Finding(vuln_id=f"secret:{rid}", title=f"Exposed secret: {rid}", kind="secret", severity="high",
                           asset=asset, location=loc, description=str(s.get("Description", ""))[:300],
                           sources=_src("gitleaks", rid, str(s.get("File", "")))))
    return merge_findings(out)


def run_gitleaks(mode: str, target: str, asset: str, **_: Any) -> ScanResult:
    return _cli("gitleaks", "gitleaks", mode, target, asset,
                lambda b, o: [b, mode, target, "--no-banner", "--redact", "--exit-code", "0",
                              "--report-format", "json", "--report-path", o], (0,), parse_gitleaks)


# ---------------------------------------------------------------- Checkov

def parse_checkov(data: Any, asset: str) -> list[Finding]:
    out = []
    for block in data if isinstance(data, list) else [data]:
        for c in ((block.get("results") or {}).get("failed_checks")) or []:
            cid = str(c.get("check_id", ""))
            line = (c.get("file_line_range") or [""])[0]
            loc = f"{c.get('file_path', '')}:{line}"
            out.append(Finding(vuln_id=cid, title=str(c.get("check_name", cid)), kind="misconfig",
                               severity=norm_severity(c.get("severity") or "medium"), asset=asset, location=loc,
                               description=f"Resource {c.get('resource', '')}", sources=_src("checkov", cid, loc)))
    return merge_findings(out)


def run_checkov(mode: str, target: str, asset: str, **_: Any) -> ScanResult:
    flag = "-d" if mode == "dir" else "-f"
    return _cli("checkov", "checkov", mode, target, asset,
                lambda b, o: [b, flag, target, "-o", "json", "--quiet", "--compact", "--skip-download"],
                (0, 1), parse_checkov, stdout=True)


def _is(d: Any, *keys: str) -> bool:
    return isinstance(d, dict) and all(k in d for k in keys)


def _first(d: Any) -> Any:
    return d[0] if isinstance(d, list) and d else d


register(Adapter("snyk", "Snyk", "Dependencies, code and containers",
                 lambda d: _is(_first(d), "vulnerabilities") or _is(d, "jsonapi") or _is(d, "ok", "error"),
                 S.parse_snyk, S.run_snyk, ["test", "code", "container"], "snyk", "SNYK_TOKEN"))
register(Adapter("trivy", "Trivy", "Images, filesystems, secrets, misconfiguration",
                 lambda d: _is(d, "SchemaVersion"), S.parse_trivy, S.run_trivy,
                 ["fs", "image", "config", "rootfs", "repo"], "trivy"))
register(Adapter("grype", "Grype", "Container images and SBOMs",
                 lambda d: _is(d, "matches", "descriptor") or _is(d, "matches", "source"), parse_grype, run_grype,
                 ["dir", "image", "sbom"], "grype"))
register(Adapter("osv-scanner", "OSV-Scanner", "Open-source dependency advisories",
                 lambda d: _is(d, "results") and isinstance(d["results"], list), parse_osv, run_osv,
                 ["source", "image", "archive"], "osv-scanner"))
register(Adapter("gitleaks", "Gitleaks", "Leaked secrets",
                 lambda d: isinstance(d, list) and (not d or _is(d[0], "RuleID", "Fingerprint")), parse_gitleaks,
                 run_gitleaks, ["dir", "git"], "gitleaks"))
register(Adapter("checkov", "Checkov", "Infrastructure-as-code misconfiguration",
                 lambda d: _is(_first(d), "check_type", "results") or _is(d, "passed", "failed", "checkov_version"),
                 parse_checkov, run_checkov, ["dir", "file"], "checkov"))
register(Adapter("sarif", "SARIF", "Any SARIF 2.1.0 scanner", lambda d: _is(d, "runs"), S.parse_sarif))
