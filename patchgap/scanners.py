"""Scanner integrations: Snyk CLI and REST API, Trivy CLI, and SARIF import."""

from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .findings import Finding, find_cve, merge_findings, norm_severity
from .platform_compat import find_binary, read_text, run_quiet, temp_dir


class ScannerError(RuntimeError):
    pass


@dataclass
class ScanResult:
    scanner: str
    asset: str
    target: str
    findings: list[Finding]
    command: list[str] = field(default_factory=list)
    origin: str = "import"  # live | import | sample
    scope: str = "default"

    def __post_init__(self) -> None:
        for f in self.findings:
            for s in f.sources:
                s["scope"] = self.scope


def _f(value: Any) -> float | None:
    try:
        return float(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _src(scanner: str, sid: str, target: str) -> list[dict[str, str]]:
    return [{"scanner": scanner, "id": sid, "target": target}]


def _cwes(values: Any) -> list[str]:
    out: list[str] = []
    for v in values or []:
        s = str(v).upper()
        if s.startswith("CWE-") and s not in out:
            out.append(s)
    return out


# ---------------------------------------------------------------- Snyk parsing

def _snyk_package(v: dict[str, Any]) -> str:
    name = str(v.get("packageName") or v.get("moduleName") or "")
    # Snyk may report OS packages as "source/binary".
    if v.get("packageManager") in ("deb", "rpm", "apk") and "/" in name:
        return name.split("/")[0]
    return name


def parse_snyk(data: Any, asset: str) -> list[Finding]:
    """Parse `snyk test --json`, `snyk container test --json`, `snyk code test --json` and REST issues."""
    if isinstance(data, list):
        out: list[Finding] = []
        for item in data:
            out.extend(parse_snyk(item, asset))
        return merge_findings(out)
    if not isinstance(data, dict):
        raise ScannerError("Unrecognized Snyk output")
    if "runs" in data:
        return parse_sarif(data, asset, scanner="snyk")
    if "data" in data and ("jsonapi" in data or isinstance(data.get("data"), list)):
        return parse_snyk_api(data, asset)
    if "error" in data and "vulnerabilities" not in data:
        raise ScannerError(f"Snyk reported an error: {data.get('error')}")
    if "vulnerabilities" not in data:
        raise ScannerError("Snyk output has no 'vulnerabilities' array")

    target = str(data.get("displayTargetFile") or data.get("projectName") or data.get("path") or "")
    out = []
    for v in data.get("vulnerabilities") or []:
        if v.get("type") == "license":
            continue
        ids = v.get("identifiers") or {}
        cve = find_cve(ids.get("CVE"), v.get("id"))
        cvss = _f(v.get("cvssScore"))
        fixed = v.get("fixedIn") or []
        sid = str(v.get("id", ""))
        ghsa = next((str(x) for x in ids.get("GHSA") or [] if str(x).startswith("GHSA-")), "")
        out.append(Finding(
            vuln_id=cve or ghsa or sid, cve=cve, title=str(v.get("title", sid)),
            severity=norm_severity(v.get("severityWithCritical") or v.get("severity"), cvss), cvss=cvss, asset=asset,
            package=_snyk_package(v),
            version=str(v.get("version", "")),
            fixed_version=", ".join(map(str, fixed)) if isinstance(fixed, list) else str(fixed),
            cwes=_cwes(ids.get("CWE")), location=target,
            description=str(v.get("description", ""))[:600],
            sources=_src("snyk", sid, target),
        ))
    # Container scans list application dependency findings separately.
    for app in data.get("applications") or []:
        out.extend(parse_snyk(app, asset))
    return merge_findings(out)


def parse_snyk_api(data: dict[str, Any], asset: str) -> list[Finding]:
    """Parse the Snyk REST API `GET /rest/orgs/{org_id}/issues` response."""
    out = []
    for item in data.get("data") or []:
        a = item.get("attributes") or {}
        if a.get("ignored") or a.get("status") == "resolved":
            continue
        problems = [p.get("id", "") for p in a.get("problems") or []]
        cve = find_cve(problems)
        sid = next((p for p in problems if str(p).startswith("SNYK")), "") or str(a.get("key") or item.get("id", ""))
        scores = [_f(s.get("score")) for s in a.get("severities") or []]
        scores = [s for s in scores if s is not None]
        cvss = max(scores) if scores else None
        pkg = ver = loc = ""
        for coord in a.get("coordinates") or []:
            for rep in coord.get("representations") or []:
                dep = rep.get("dependency")
                if dep and not pkg:
                    pkg, ver = dep.get("package_name", ""), dep.get("package_version", "")
                sl = rep.get("sourceLocation")
                if sl and not loc:
                    line = ((sl.get("region") or {}).get("start") or {}).get("line", "")
                    loc = f"{sl.get('file', '')}:{line}"
                if rep.get("resourcePath") and not loc:
                    loc = rep["resourcePath"]
        kind = {"code": "code", "config": "misconfig", "cloud": "misconfig", "secrets": "secret"}.get(a.get("type", ""), "vulnerability")
        if a.get("type") == "license":
            continue
        scan_item = (((item.get("relationships") or {}).get("scan_item") or {}).get("data") or {}).get("id", "")
        out.append(Finding(
            vuln_id=cve or sid, cve=cve, title=str(a.get("title", sid)), kind=kind,
            severity=norm_severity(a.get("effective_severity_level"), cvss), cvss=cvss, asset=asset,
            package=pkg, version=ver, location=loc,
            cwes=_cwes(c.get("id") for c in a.get("classes") or []),
            description=str(a.get("description", ""))[:600],
            sources=_src("snyk", sid, scan_item),
        ))
    return merge_findings(out)


# ---------------------------------------------------------------- Trivy parsing

def parse_trivy(data: dict[str, Any], asset: str) -> list[Finding]:
    if not isinstance(data, dict) or "SchemaVersion" not in data:
        raise ScannerError("Not a Trivy JSON report (missing SchemaVersion)")
    artifact = str(data.get("ArtifactName", ""))
    out: list[Finding] = []
    for r in data.get("Results") or []:
        target = str(r.get("Target", artifact))
        # OS packages are grouped by source package so they line up with other scanners.
        upstream: dict[str, str] = {}
        if r.get("Class") == "os-pkgs":
            for p in r.get("Packages") or []:
                if p.get("SrcName"):
                    upstream[str(p.get("ID") or p.get("Name"))] = str(p["SrcName"])
        for v in r.get("Vulnerabilities") or []:
            vid = str(v.get("VulnerabilityID", ""))
            cve = find_cve(vid)
            scores = []
            for src in (v.get("CVSS") or {}).values():
                s = _f(src.get("V3Score") or src.get("V40Score") or src.get("V2Score"))
                if s is not None:
                    scores.append(s)
            nvd = (v.get("CVSS") or {}).get("nvd") or {}
            cvss = _f(nvd.get("V3Score")) or (max(scores) if scores else None)
            out.append(Finding(
                vuln_id=cve or vid, cve=cve, title=str(v.get("Title") or vid)[:200],
                severity=norm_severity(v.get("Severity"), cvss), cvss=cvss, asset=asset,
                package=upstream.get(str(v.get("PkgID") or v.get("PkgName"))) or str(v.get("PkgName", "")),
                version=str(v.get("InstalledVersion", "")),
                fixed_version=str(v.get("FixedVersion") or ""), cwes=_cwes(v.get("CweIDs")),
                location=str(v.get("PkgPath") or target), description=str(v.get("Description", ""))[:600],
                sources=_src("trivy", vid, target),
            ))
        for m in r.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            mid = str(m.get("AVDID") or m.get("ID", ""))
            line = (m.get("CauseMetadata") or {}).get("StartLine")
            out.append(Finding(
                vuln_id=mid, title=str(m.get("Title", mid)), kind="misconfig",
                severity=norm_severity(m.get("Severity")), asset=asset,
                location=f"{target}:{line}" if line else target,
                description=str(m.get("Message") or m.get("Description", ""))[:600],
                sources=_src("trivy", mid, target),
            ))
        for s in r.get("Secrets") or []:
            sid = str(s.get("RuleID", "secret"))
            # The matched secret value is deliberately never stored.
            out.append(Finding(
                vuln_id=f"secret:{sid}", title=str(s.get("Title", sid)), kind="secret",
                severity=norm_severity(s.get("Severity")), asset=asset,
                location=f"{target}:{s.get('StartLine', '')}",
                description=f"Exposed secret ({s.get('Category', 'unknown')}); value redacted",
                sources=_src("trivy", sid, target),
            ))
    return merge_findings(out)


# ---------------------------------------------------------------- SARIF parsing

def parse_sarif(data: dict[str, Any], asset: str, scanner: str | None = None) -> list[Finding]:
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        raise ScannerError("Not a SARIF document (missing runs)")
    out: list[Finding] = []
    for run in data["runs"]:
        driver = (run.get("tool") or {}).get("driver") or {}
        tool = str(driver.get("name", "sarif"))
        name = scanner or ("snyk" if "snyk" in tool.lower() else "trivy" if "trivy" in tool.lower() else f"sarif:{tool.lower().replace(' ', '-')}")
        rules = driver.get("rules") or []
        by_id = {r.get("id"): r for r in rules}
        for res in run.get("results") or []:
            rid = res.get("ruleId") or (res.get("rule") or {}).get("id") or ""
            rule = by_id.get(rid)
            if rule is None and isinstance(res.get("ruleIndex"), int) and res["ruleIndex"] < len(rules):
                rule = rules[res["ruleIndex"]]
            rule = rule or {}
            props = {**(rule.get("properties") or {}), **(res.get("properties") or {})}
            msg = str((res.get("message") or {}).get("text", ""))
            title = str((rule.get("shortDescription") or {}).get("text") or rule.get("name") or rid)
            cve = find_cve(rid, props.get("tags"), props.get("cve"), title, msg)
            cvss = _f(props.get("security-severity") or props.get("cvssv3_baseScore"))
            cwes = _cwes(props.get("cwe")) or _cwes(
                t.upper().replace("EXTERNAL/CWE/", "") for t in props.get("tags") or [])
            loc = ""
            for l in res.get("locations") or []:
                pl = l.get("physicalLocation") or {}
                uri = (pl.get("artifactLocation") or {}).get("uri", "")
                line = (pl.get("region") or {}).get("startLine")
                loc = f"{uri}:{line}" if line else uri
                break
            level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level")
            sev = norm_severity(props.get("severity")) if props.get("severity") else (
                norm_severity(None, cvss) if cvss is not None else norm_severity(level))
            pkg = str(props.get("package") or props.get("packageName") or "")
            kind = "vulnerability" if cve or pkg else ("misconfig" if "iac" in tool.lower() or props.get("kind") == "misconfig" else "code")
            out.append(Finding(
                vuln_id=cve or str(rid), cve=cve, title=title[:200], severity=sev, cvss=cvss, asset=asset,
                kind=kind, package=pkg, version=str(props.get("version", "")),
                fixed_version=str(props.get("fixedVersion", "")), cwes=cwes, location=loc,
                description=msg[:600], sources=_src(name, str(rid), tool),
            ))
    return merge_findings(out)


def import_scan(path: str | Path, asset: str, fmt: str = "auto", origin: str = "import") -> ScanResult:
    p = Path(path)
    try:
        data = json.loads(read_text(p))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as e:
        raise ScannerError(f"Cannot read scan file {p}: {e}") from e
    from . import adapters
    if fmt == "auto":
        fmt = adapters.detect(data).name
    if fmt not in ("snyk", "trivy", "sarif"):
        a = adapters.get(fmt)
        scope = "image" if fmt == "grype" and isinstance(data, dict) and (data.get("source") or {}).get("type") == "image" else "default"
        return ScanResult(scanner=a.name, asset=asset, target=p.name, findings=a.parse(data, asset), origin=origin, scope=scope)
    if fmt == "snyk":
        findings, scanner = parse_snyk(data, asset), "snyk"
    elif fmt == "trivy":
        findings, scanner = parse_trivy(data, asset), "trivy"
    elif fmt == "sarif":
        findings = parse_sarif(data, asset)
        runs = data.get("runs") or [{}]
        tool = str(((runs[0].get("tool") or {}).get("driver") or {}).get("name", "sarif"))
        scanner = "snyk" if "snyk" in tool.lower() else "trivy" if "trivy" in tool.lower() else f"sarif:{tool.lower().replace(' ', '-')}"
    else:
        raise ScannerError(f"Unknown format {fmt}")
    scope = "default"
    if isinstance(data, dict):
        if "runs" in data and scanner == "snyk":
            scope = "code"
        elif "jsonapi" in data:
            scope = "api"
        elif data.get("ArtifactType") == "container_image" or str(data.get("projectName", "")).startswith("docker-image|"):
            scope = "image"
    return ScanResult(scanner=scanner, asset=asset, target=p.name, findings=findings, origin=origin, scope=scope)


# ---------------------------------------------------------------- live drivers

def _binary(name: str) -> str:
    path = find_binary(name, f"PATCHGAP_{name.upper()}_BIN")
    if not path:
        raise ScannerError(f"{name} CLI not found on PATH (or set PATCHGAP_{name.upper()}_BIN)")
    return path


def _run(cmd: list[str], timeout: float, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    try:
        return run_quiet(cmd, timeout, env)
    except subprocess.TimeoutExpired as e:
        raise ScannerError(f"{Path(cmd[0]).name} timed out after {timeout} seconds") from e
    except (OSError, ValueError) as e:
        raise ScannerError(f"Could not run {Path(cmd[0]).name}: {e}") from e


def snyk_command(mode: str, target: str, out_file: str, binary: str = "snyk",
                 severity: str = "", file: str = "", all_projects: bool = False) -> list[str]:
    if mode == "test":
        cmd = [binary, "test", target]
    elif mode == "code":
        cmd = [binary, "code", "test", target]
    elif mode == "container":
        cmd = [binary, "container", "test", target]
    else:
        raise ScannerError(f"Unknown Snyk mode {mode}")
    if file:
        cmd.append(f"--file={file}")
    if all_projects and mode == "test":
        cmd.append("--all-projects")
    if severity:
        if mode == "code" and severity == "critical":
            severity = "high"  # Snyk Code does not use the critical level
        cmd.append(f"--severity-threshold={severity}")
    cmd.append(f"--json-file-output={out_file}")
    return cmd


_SNYK_LOGIN: dict[str, tuple[float, bool]] = {}


def snyk_cli_logged_in(binary: str | None = None, ttl: float = 300) -> bool:
    """Ask the Snyk CLI whether it has its own `snyk auth` login. The identity it prints is discarded."""
    binary = binary or find_binary("snyk", "PATCHGAP_SNYK_BIN")
    if not binary:
        return False
    hit = _SNYK_LOGIN.get(binary)
    if hit and time.monotonic() - hit[0] < ttl:
        return hit[1]
    try:
        ok = subprocess.run([binary, "whoami"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        ok = False
    _SNYK_LOGIN[binary] = (time.monotonic(), ok)
    return ok


def snyk_auth_mode() -> str:
    if os.environ.get("SNYK_TOKEN", "").strip():
        return "token"
    return "cli-login" if snyk_cli_logged_in() else ""


def run_snyk(mode: str, target: str, asset: str, severity: str = "", file: str = "",
             all_projects: bool = False, timeout: int = 900) -> ScanResult:
    token = os.environ.get("SNYK_TOKEN", "").strip()
    if not token and not snyk_cli_logged_in():
        raise ScannerError("Snyk is not authenticated; run 'snyk auth', set SNYK_TOKEN, or import a saved Snyk JSON report")
    binary = _binary("snyk")
    with temp_dir("patchgap-snyk-") as tmp:
        out = os.path.join(tmp, "snyk.json")
        cmd = snyk_command(mode, target, out, binary, severity, file, all_projects)
        env = dict(os.environ, SNYK_TOKEN=token) if token else dict(os.environ)
        if not token:
            env.pop("SNYK_TOKEN", None)
        proc = _run(cmd, timeout, env)
        # 0 = clean, 1 = vulnerabilities found, 2 = failure, 3 = no supported projects
        if proc.returncode == 3:
            raise ScannerError(f"Snyk found no supported project at {target}")
        if proc.returncode not in (0, 1):
            detail = (proc.stderr or proc.stdout or "").strip()
            if "SNYK-CODE-0005" in detail or "Snyk Code is not supported" in detail:
                raise ScannerError("Snyk Code is not enabled for this Snyk organization (SNYK-CODE-0005)")
            if token:
                detail = detail.replace(token, "[redacted]")
            detail = detail[-400:]
            raise ScannerError(f"Snyk exited with code {proc.returncode}: {detail}")
        if not os.path.exists(out):
            raise ScannerError("Snyk did not write its JSON output file")
        data = json.loads(read_text(out))
    shown = [c if not c.startswith("--json-file-output=") else "--json-file-output=<tmp>" for c in cmd]
    scope = {"code": "code", "container": "image"}.get(mode, "default")
    return ScanResult("snyk", asset, target, parse_snyk(data, asset), shown, "live", scope)


SNYK_API_VERSION = "2024-10-15"


def fetch_snyk_issues(org_id: str, asset: str, project_id: str = "", max_pages: int = 50) -> ScanResult:
    token = os.environ.get("SNYK_TOKEN", "").strip()
    if not token:
        raise ScannerError("SNYK_TOKEN is not set; the Snyk REST API needs an API token (the 'snyk auth' login covers CLI scans only)")
    base = os.environ.get("SNYK_API", "https://api.snyk.io").rstrip("/")
    params = {"version": SNYK_API_VERSION, "limit": "100", "status": "open", "ignored": "false"}
    if project_id:
        params.update({"scan_item.id": project_id, "scan_item.type": "project"})
    url: str | None = f"{base}/rest/orgs/{urllib.parse.quote(org_id)}/issues?{urllib.parse.urlencode(params)}"
    items: list[dict[str, Any]] = []
    for _ in range(max_pages):
        if not url:
            break
        req = urllib.request.Request(url, headers={"Authorization": f"Token {token}", "Accept": "application/vnd.api+json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                page = json.load(resp)
        except Exception as e:  # noqa: BLE001
            raise ScannerError(f"Snyk API request failed: {str(e).replace(token, '[redacted]')}") from e
        items.extend(page.get("data") or [])
        nxt = (page.get("links") or {}).get("next")
        if isinstance(nxt, dict):
            nxt = nxt.get("href")
        if nxt:
            if nxt.startswith("/rest/"):
                url = base + nxt
            elif nxt.startswith("/"):
                url = base + "/rest" + nxt
            elif nxt.startswith(base + "/"):
                url = nxt
            else:
                raise ScannerError("Snyk API returned an unexpected pagination link")
        else:
            url = None
    else:
        if url:
            raise ScannerError("Snyk API pagination limit reached; refusing to import a partial result")
    return ScanResult("snyk", asset, f"org:{org_id}", parse_snyk_api({"data": items}, asset),
                      ["GET", f"/rest/orgs/{org_id}/issues"], "live", "api")


def trivy_command(mode: str, target: str, out_file: str, binary: str = "trivy",
                  scanners: str = "vuln,misconfig,secret", severity: str = "") -> list[str]:
    if mode not in ("fs", "image", "config", "rootfs", "repo"):
        raise ScannerError(f"Unknown Trivy mode {mode}")
    cmd = [binary, mode, "--format", "json", "--quiet", "--output", out_file]
    if mode != "config":
        cmd += ["--scanners", scanners]
    if severity:
        cmd += ["--severity", severity.upper()]
    cmd.append(target)
    return cmd


def run_trivy(mode: str, target: str, asset: str, scanners: str = "vuln,misconfig,secret",
              severity: str = "", timeout: int = 900) -> ScanResult:
    binary = _binary("trivy")
    with temp_dir("patchgap-trivy-") as tmp:
        out = os.path.join(tmp, "trivy.json")
        cmd = trivy_command(mode, target, out, binary, scanners, severity)
        proc = _run(cmd, timeout)
        if proc.returncode != 0 or not os.path.exists(out):
            raise ScannerError(f"Trivy exited with code {proc.returncode}: {(proc.stderr or '')[-400:]}")
        data = json.loads(read_text(out))
    shown = ["<tmp>" if c == out else c for c in cmd]
    scope = "image" if mode == "image" else "config" if mode == "config" else "default"
    return ScanResult("trivy", asset, target, parse_trivy(data, asset), shown, "live", scope)


def scanner_status() -> dict[str, Any]:
    def has(n: str) -> bool:
        return bool(find_binary(n, f"PATCHGAP_{n.upper()}_BIN"))
    return {
        "snyk": {"cli": has("snyk"), "token": bool(os.environ.get("SNYK_TOKEN", "").strip()), "auth": snyk_auth_mode()},
        "trivy": {"cli": has("trivy")},
    }
