import json
import os
import stat
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
import yaml

from patchgap import adapters, rules as R, scanners as S, templates as T
from patchgap.agent import AgentConfig, PatchGapAgent
from patchgap.assets import Asset, prioritize
from patchgap.bench import run_benchmark
from patchgap.cli import main
from patchgap.engine import CompiledRule, RuleError
from patchgap.findings import Finding, merge_findings
from patchgap.intel import Intel
from patchgap.tickets import export_tickets, push_github
from patchgap.workspace import SAMPLE, Workspace, load_events

SC = SAMPLE / "scans"


@pytest.fixture()
def ws():
    w = Workspace(persist=False)
    w.load_sample()
    return w


def fake_bin(tmp_path, name, body):
    if os.name == "nt":
        script = tmp_path / f"{name}.py"
        script.write_text(f"import sys, os, json, shutil\n{body}\n", encoding="utf-8")
        p = tmp_path / f"{name}.cmd"
        p.write_text(f'@"{sys.executable}" "{script}" %*\r\n@exit /b %ERRORLEVEL%\r\n', encoding="utf-8")
        return str(p)
    p = tmp_path / name
    p.write_text(f"#!{sys.executable}\nimport sys, os, json, shutil\n{body}\n")
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return str(p)


# ---------------- scanners

def test_snyk_cli_json():
    fs = S.import_scan(SC / "checkout-snyk.json", "a").findings
    f = next(x for x in fs if x.cve == "CVE-2021-44228")
    assert f.severity == "critical" and f.cvss == 10.0 and f.fixed_version == "2.15.0" and f.scanners == ["snyk"]


def test_snyk_all_projects_list():
    d = json.loads((SC / "checkout-snyk.json").read_text(encoding="utf-8"))
    assert len(S.parse_snyk([d, d], "a")) == len(d["vulnerabilities"])


def test_snyk_container_applications():
    r = S.import_scan(SC / "partner-portal-snyk-container.json", "a")
    assert {f.cve for f in r.findings} == {"CVE-2021-41773", "CVE-2017-5638"} and r.scope == "image"


def test_snyk_code_sarif():
    r = S.import_scan(SC / "checkout-snyk-code.json", "a")
    assert r.scanner == "snyk" and r.scope == "code"
    assert {f.kind for f in r.findings} == {"code"} and "CWE-89" in r.findings[0].cwes


def test_snyk_api_parse_skips_resolved():
    d = json.loads((SC / "wiki-snyk-api.json").read_text(encoding="utf-8"))
    d["data"][1]["attributes"]["status"] = "resolved"
    fs = S.parse_snyk_api(d, "a")
    assert [f.cve for f in fs] == ["CVE-2023-22515"] and fs[0].package.endswith("confluence")


def test_snyk_command_flags():
    assert S.snyk_command("test", ".", "o.json") == ["snyk", "test", ".", "--json-file-output=o.json"]
    assert S.snyk_command("code", ".", "o", severity="critical") == ["snyk", "code", "test", ".", "--severity-threshold=high", "--json-file-output=o"]
    assert S.snyk_command("container", "img:1", "o", file="Dockerfile")[1:5] == ["container", "test", "img:1", "--file=Dockerfile"]


@pytest.mark.parametrize("code,ok", [(0, True), (1, True), (2, False), (3, False)])
def test_snyk_exit_codes(tmp_path, monkeypatch, code, ok):
    b = fake_bin(tmp_path, "snyk", f"""
assert os.environ['SNYK_TOKEN'] == 'tok-123'
out = [a.split('=',1)[1] for a in sys.argv if a.startswith('--json-file-output=')][0]
shutil.copy({str(SC / 'checkout-snyk.json')!r}, out)
print('failure with tok-123', file=sys.stderr)
sys.exit({code})""")
    monkeypatch.setenv("PATCHGAP_SNYK_BIN", b)
    monkeypatch.setenv("SNYK_TOKEN", "tok-123")
    if ok:
        r = S.run_snyk("test", ".", "a")
        assert r.origin == "live" and len(r.findings) == 4
    else:
        with pytest.raises(S.ScannerError) as e:
            S.run_snyk("test", ".", "a")
        assert "tok-123" not in str(e.value)


def test_snyk_requires_token(tmp_path, monkeypatch):
    monkeypatch.delenv("SNYK_TOKEN", raising=False)
    monkeypatch.setenv("PATCHGAP_SNYK_BIN", fake_bin(tmp_path, "snyk", "sys.exit(2)"))
    with pytest.raises(S.ScannerError, match="SNYK_TOKEN"):
        S.run_snyk("test", ".", "a")
    assert not adapters.get("snyk").status()["ready"]


def test_snyk_cli_login(tmp_path, monkeypatch):
    b = fake_bin(tmp_path, "snyk", f"""
assert 'SNYK_TOKEN' not in os.environ
if sys.argv[1] == 'whoami':
    print('someone@example.com'); sys.exit(0)
out = [a.split('=',1)[1] for a in sys.argv if a.startswith('--json-file-output=')][0]
shutil.copy({str(SC / 'checkout-snyk.json')!r}, out)
sys.exit(1)""")
    monkeypatch.delenv("SNYK_TOKEN", raising=False)
    monkeypatch.setenv("PATCHGAP_SNYK_BIN", b)
    st = adapters.get("snyk").status()
    assert st["ready"] and st["auth"] == "cli-login" and "example.com" not in json.dumps(st)
    assert len(S.run_snyk("test", ".", "a").findings) == 4
    with pytest.raises(S.ScannerError, match="SNYK_TOKEN"):
        S.fetch_snyk_issues("o1", "a")


def test_snyk_code_unavailable(tmp_path, monkeypatch):
    b = fake_bin(tmp_path, "snyk", "print('Snyk Code is not supported for your current organization: acme (SNYK-CODE-0005)', file=sys.stderr); sys.exit(2)")
    monkeypatch.setenv("PATCHGAP_SNYK_BIN", b)
    monkeypatch.setenv("SNYK_TOKEN", "tok")
    with pytest.raises(S.ScannerError) as e:
        S.run_snyk("code", ".", "a")
    assert "SNYK-CODE-0005" in str(e.value) and "acme" not in str(e.value)


def serve(handler):
    srv = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def test_snyk_api_pagination(monkeypatch):
    data = json.loads((SC / "wiki-snyk-api.json").read_text(encoding="utf-8"))["data"]
    seen = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            seen.append((self.path, self.headers["Authorization"]))
            page = {"data": data[1:], "links": {}} if "starting_after" in self.path else \
                {"data": data[:1], "links": {"next": "/orgs/o1/issues?version=2024-10-15&starting_after=x"}}
            body = json.dumps(page).encode()
            self.send_response(200); self.end_headers(); self.wfile.write(body)

    srv, base = serve(H)
    monkeypatch.setenv("SNYK_TOKEN", "t")
    monkeypatch.setenv("SNYK_API", base)
    try:
        r = S.fetch_snyk_issues("o1", "a")
    finally:
        srv.shutdown()
    assert len(r.findings) == 2 and seen[0][1] == "Token t" and seen[0][0].startswith("/rest/orgs/o1/issues?version=")


def test_trivy_parse_and_secret_redaction():
    fs = S.import_scan(SC / "checkout-trivy.json", "a").findings
    assert any(f.kind == "misconfig" for f in fs) and any(f.cve == "CVE-2021-44228" for f in fs)
    sec = S.parse_trivy({"SchemaVersion": 2, "Results": [{"Target": "x", "Secrets": [
        {"RuleID": "aws", "Title": "AWS", "Severity": "CRITICAL", "StartLine": 3, "Match": "SUPERSECRET"}]}]}, "a")
    assert "SUPERSECRET" not in json.dumps(sec[0].to_dict())


def test_trivy_command():
    c = S.trivy_command("fs", ".", "o.json")
    assert c[:2] == ["trivy", "fs"] and "vuln,misconfig,secret" in c and c[-1] == "."
    assert "--scanners" not in S.trivy_command("config", ".", "o")


@pytest.mark.parametrize("file,scanner", [("checkout-grype.json", "grype"), ("checkout-osv.json", "osv-scanner"),
                                          ("billing-gitleaks.json", "gitleaks"), ("billing-checkov.json", "checkov"),
                                          ("broker.sarif", "sarif:inventory-scanner"), ("wiki-snyk-api.json", "snyk")])
def test_adapter_detection(file, scanner):
    r = S.import_scan(SC / file, "a")
    assert r.scanner == scanner and r.findings


def test_grype_and_osv_map_to_cve():
    g = {f.cve: f for f in S.import_scan(SC / "checkout-grype.json", "a").findings}
    o = {f.cve: f for f in S.import_scan(SC / "checkout-osv.json", "a").findings}
    assert g["CVE-2022-42889"].fixed_version == "1.10.0" and "1.10.0" in o["CVE-2022-42889"].fixed_version
    assert "CWE-94" in o["CVE-2022-42889"].cwes


def test_gitleaks_drops_secret():
    fs = adapters.parse_gitleaks([{"RuleID": "x", "File": "f", "StartLine": 1, "Secret": "LEAKME", "Match": "LEAKME"}], "a")
    assert "LEAKME" not in json.dumps(fs[0].to_dict())


def test_custom_adapter(tmp_path):
    adapters.register(adapters.Adapter("acme", "Acme", "test", lambda d: isinstance(d, dict) and "acme" in d,
                                       lambda d, a: [Finding(vuln_id=d["acme"], cve=d["acme"], title="t", severity="high", asset=a,
                                                             sources=[{"scanner": "acme", "id": "1", "target": ""}])]))
    try:
        p = tmp_path / "x.json"; p.write_text('{"acme": "CVE-2021-44228"}')
        assert S.import_scan(p, "a").scanner == "acme"
    finally:
        del adapters.REGISTRY["acme"]


def test_unknown_format(tmp_path):
    p = tmp_path / "x.json"; p.write_text('{"hello": 1}')
    with pytest.raises(S.ScannerError):
        S.import_scan(p, "a")


def test_merge_dedup():
    a = Finding("CVE-1", "t", "high", "x", cve="CVE-2021-44228", package="org.apache:log4j-core", sources=[{"scanner": "snyk", "id": "1", "target": ""}])
    b = Finding("CVE-1", "t", "critical", "x", cve="CVE-2021-44228", package="log4j-core", cvss=10.0, sources=[{"scanner": "grype", "id": "2", "target": ""}])
    c = Finding("CVE-1", "t", "high", "y", cve="CVE-2021-44228", package="log4j-core", sources=[{"scanner": "trivy", "id": "3", "target": ""}])
    m = merge_findings([a, b, c])
    assert len(m) == 2 and m[0].scanners == ["grype", "snyk"] and m[0].severity == "critical"


def _osv_doc(pkg, vuln, group):
    return {"results": [{"source": {"path": "/var/lib/dpkg/status"},
                         "packages": [{"package": pkg, "vulnerabilities": [vuln], "groups": [group]}]}]}


def test_os_packages_merge_by_source_package():
    cve = "CVE-2019-1010022"
    trivy = {"SchemaVersion": 2, "Results": [{"Target": "img", "Class": "os-pkgs",
             "Packages": [{"ID": "libc-bin@2.41", "Name": "libc-bin", "SrcName": "glibc"},
                          {"ID": "libc6@2.41", "Name": "libc6", "SrcName": "glibc"}],
             "Vulnerabilities": [{"VulnerabilityID": cve, "PkgID": f"{n}@2.41", "PkgName": n, "Severity": "LOW"}
                                 for n in ("libc-bin", "libc6")]}]}
    grype = {"matches": [{"vulnerability": {"id": cve, "severity": "Low"},
                          "artifact": {"name": "libc6", "type": "deb", "upstreams": [{"name": "glibc"}]}}]}
    osv = _osv_doc({"name": "glibc", "ecosystem": "Debian:13", "os_package_name": "libc-bin"},
                   {"id": "DEBIAN-" + cve, "upstream": [cve]}, {"ids": ["DEBIAN-" + cve], "aliases": []})
    snyk = {"vulnerabilities": [{"id": "SNYK-DEBIAN13-GLIBC-1", "identifiers": {"CVE": [cve]},
                                 "packageName": "glibc/libc6", "packageManager": "deb", "severity": "low"}]}
    m = merge_findings(S.parse_trivy(trivy, "a") + adapters.parse_grype(grype, "a")
                       + adapters.parse_osv(osv, "a") + S.parse_snyk(snyk, "a"))
    assert len(m) == 1 and m[0].package == "glibc" and m[0].cve == cve
    assert m[0].scanners == ["grype", "osv-scanner", "snyk", "trivy"]


def test_language_packages_keep_their_name():
    trivy = {"SchemaVersion": 2, "Results": [{"Target": "x", "Class": "lang-pkgs",
             "Packages": [{"ID": "lodash@1", "Name": "lodash", "SrcName": "other"}],
             "Vulnerabilities": [{"VulnerabilityID": "CVE-2021-23337", "PkgID": "lodash@1", "PkgName": "lodash"}]}]}
    grype = {"matches": [{"vulnerability": {"id": "CVE-2021-23337"},
                          "artifact": {"name": "lodash", "type": "npm", "upstreams": [{"name": "other"}]}}]}
    assert S.parse_trivy(trivy, "a")[0].package == adapters.parse_grype(grype, "a")[0].package == "lodash"


def test_osv_fix_comes_from_matching_release():
    def aff(eco, fixed=None):
        ev = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
        return {"package": {"name": "glibc", "ecosystem": eco}, "ranges": [{"events": ev}]}
    v = {"id": "DEBIAN-CVE-2024-0001", "affected": [aff("Debian:12", "2.36-9"), aff("Debian:13")]}
    g = {"ids": [v["id"]], "aliases": [v["id"]]}
    assert adapters.parse_osv(_osv_doc({"name": "glibc", "ecosystem": "Debian:13"}, v, g), "a")[0].fixed_version == ""
    assert adapters.parse_osv(_osv_doc({"name": "glibc", "ecosystem": "Debian:12"}, v, g), "a")[0].fixed_version == "2.36-9"


def test_ghsa_alias_merges_non_cve_advisories():
    ghsa = "GHSA-5p4m-2wfm-xmqj"
    snyk = {"vulnerabilities": [{"id": "SNYK-JS-JSYAML-1", "identifiers": {"CVE": [], "GHSA": [ghsa]},
                                 "packageName": "js-yaml", "severity": "high"}]}
    grype = {"matches": [{"vulnerability": {"id": "X-1", "severity": "High"}, "artifact": {"name": "js-yaml"},
                          "relatedVulnerabilities": [{"id": ghsa}]}]}
    osv = _osv_doc({"name": "js-yaml", "ecosystem": "npm"}, {"id": "OTHER-1", "aliases": [ghsa]},
                   {"ids": ["OTHER-1"], "aliases": ["OTHER-1", ghsa]})
    m = merge_findings(S.parse_snyk(snyk, "a") + adapters.parse_grype(grype, "a") + adapters.parse_osv(osv, "a"))
    assert len(m) == 1 and m[0].vuln_id == ghsa and len(m[0].scanners) == 3
    assert any(s["id"] == "SNYK-JS-JSYAML-1" for s in m[0].sources)


def test_osv_archive_mode(tmp_path, monkeypatch):
    b = fake_bin(tmp_path, "osv-scanner", """
out = sys.argv[sys.argv.index("--output-file") + 1]
open(out, "w").write(json.dumps({"results": []}))
""")
    monkeypatch.setenv("PATCHGAP_OSV_SCANNER_BIN", b)
    ad = adapters.get("osv-scanner")
    assert "archive" in ad.modes
    r = ad.run("archive", "img.tar", "a")
    assert r.command[1:3] == ["scan", "image"] and r.command[-2:] == ["--archive", "img.tar"] and r.scope == "image"
    assert "--archive" not in ad.run("image", "img:1", "a").command


# ---------------- intel and priority

def test_intel_snapshot():
    i = Intel.load()
    x = i.lookup("CVE-2021-44228")
    assert x["kev"] and x["epss"] > 0.9 and not i.lookup("CVE-1999-99999")["kev"]


def test_priority_tiers():
    f = Finding("CVE-2021-44228", "t", "critical", "a", cve="CVE-2021-44228", cvss=10, fixed_version="2")
    k = Intel.load().lookup(f.cve)
    assert prioritize(f, Asset("a", exposure="internet"), k)["tier"] == "P1"
    p = prioritize(f, Asset("a", exposure="internal"), k)
    assert p["tier"] == "P2" and p["blocker"] == ""


def test_bad_asset():
    with pytest.raises(ValueError):
        Asset.from_dict({"id": "a", "exposure": "moon"})


# ---------------- engine and rules

def rule(det, cat="webserver"):
    return CompiledRule({"logsource": {"category": cat}, "detection": det})


def test_engine_operators():
    r = rule({"a": {"x|contains": ["foo", "bar"]}, "b": {"y|startswith": "z"}, "c": {"n": 5}, "condition": "a and (b or c)"})
    assert r.matches({"x": "FOO", "y": "zz"}) and r.matches({"x": "bar", "n": 5}) and not r.matches({"x": "foo"})
    assert not r.matches({"x": "foo", "n": 5, "category": "process_creation"})
    assert rule({"a": {"x|contains|all": ["a", "b"]}, "condition": "a"}).matches({"x": "ab"})
    assert rule({"a": {"x|re": "^a+$"}, "f": {"x": "aa"}, "condition": "a and not f"}).matches({"x": "aaa"})
    assert rule({"s1": {"x": 1}, "s2": {"y": 2}, "condition": "all of s*"}).matches({"x": 1, "y": 2})


@pytest.mark.parametrize("det", [{"a": {"x|bogus": 1}, "condition": "a"}, {"a": {"x": 1}, "condition": "b"},
                                 {"a": {"x": 1}, "condition": "(a"}, {"a": {"x": 1}}])
def test_engine_rejects(det):
    with pytest.raises(RuleError):
        rule(det)


@pytest.mark.parametrize("t", T.CURATED + list(T.CLASS_TEMPLATES.values()), ids=lambda t: t["key"])
def test_every_template_validates(t):
    r = R.build_rule(t, (t["cves"] or ["CVE-2020-0001"])[0])
    assert R.validate(r)["passed"], r["validation"]
    assert r["formats"]["kql"].split("\n")[0] == R.SENTINEL[r["category"]][0]
    assert r["formats"]["spl"].startswith("index=*")
    assert yaml.safe_load(r["formats"]["sigma"])["id"] == r["sigma"]["id"]
    if r["category"] != "webserver":
        assert yaml.safe_load(r["formats"]["falco"])[0]["condition"].startswith("evt.type")


def test_noisy_rule_fails():
    t = R.llm_template({"category": "webserver", "field": "cs-uri-stem", "operator": "contains", "values": ["/api"]})
    r = R.build_rule(t, "CVE-2020-0001")
    v = R.validate(r)
    assert not v["passed"] and v["false_positives"] > 0 and r["status"] == "failed"


def test_llm_template_limits():
    with pytest.raises(RuleError):
        R.llm_template({"category": "webserver", "field": "nope", "values": ["abcd"]})
    with pytest.raises(RuleError):
        R.llm_template({"category": "webserver", "field": "cs-uri-stem", "values": ["a"]})


def test_coverage_levels():
    f = lambda c, cwes=(): Finding(c, "t", "high", "a", cve=c, cwes=list(cwes))
    assert R.coverage_for(f("CVE-2021-44228"))["level"] == "cve-specific"
    assert R.coverage_for(f("CVE-2026-140097"))["level"] == "cve-specific"
    assert R.coverage_for(f("CVE-2022-37434", ["CWE-94"]))["level"] == "none"
    assert R.coverage_for(f("CVE-2026-123158", ["CWE-394"]))["level"] == "none"
    assert "sshd authentication" in R.coverage_for(f("CVE-2026-123158", ["CWE-394"]))["reason"]
    assert R.coverage_for(f("CVE-2030-0001", ["CWE-89"]))["level"] == "class-generic"
    assert R.coverage_for(f("CVE-2030-0003", ["CWE-79"]))["level"] == "class-generic"
    assert R.coverage_for(f("CVE-2030-0004", ["CWE-1321"]))["level"] == "class-generic"
    assert R.coverage_for(f("CVE-2030-0002", ["CWE-400"]))["level"] == "none"


def test_control_manifests(ws):
    g = ws.gap("CVE-2021-44228")
    kinds = {c["kind"]: c for c in g["controls"]}
    assert "SecRule" in kinds["waf"]["manifest"]
    assert yaml.safe_load(kinds["network"]["manifest"])["kind"] == "NetworkPolicy"
    assert yaml.safe_load(kinds["admission"]["manifest"])["kind"] == "ClusterPolicy"


# ---------------- lifecycle

def test_sample_workspace(ws):
    s = ws.summary()
    assert s["gaps_open"] == 17 and s["rules_validated"] == s["rules"] == 15 and s["hits"] == 7
    assert ws.gap("CVE-2021-44228")["scanners"] == ["grype", "osv-scanner", "snyk", "trivy"]
    assert not any(g["asset"] == "billing-batch" for g in ws.gaps.values())
    assert ws.gap("CVE-2022-37434")["status"] == "uncovered"


def test_replay_ignores_unvalidated():
    w = Workspace(persist=False)
    w.load_sample(validate=False, replay=False)
    assert w.replay(load_events(SAMPLE / "logs" / "history.jsonl"))["hits"] == 0


def test_replay_scoped_to_asset(ws):
    e = dict(T.CURATED[0]["attacks"][0], asset="wiki")
    assert ws.replay([e])["hits"] == 0


def test_rescan_closes_and_retires(ws):
    res = ws.sample_rescan()
    g = ws.gap("CVE-2021-44228")
    assert g["id"] in res["closed"] and g["status"] == "closed"
    assert all(r["status"] == "retired" for r in g["rules"]) and all(c["status"] == "retired" for c in g["controls"])
    assert ws.gap("CVE-2022-42889")["status"] == "covered"


def test_partial_rescan_keeps_gap(ws):
    res = ws.rescan([S.import_scan(SAMPLE / "rescan" / "checkout-trivy.json", "checkout-api")])
    g = ws.gap("CVE-2021-44228")
    assert g["id"] in res["partial"] and g["status"] != "closed"


def test_reopen(ws):
    ws.sample_rescan()
    ws.ingest(S.import_scan(SC / "checkout-trivy.json", "checkout-api"))
    assert any(g["cve"] == "CVE-2021-44228" for g in ws.open_gaps())


def test_updates_and_audit(ws):
    g = ws.update_gap("CVE-2022-22965", owner="secops", deadline="2027-02-01")
    assert g["owner"] == "secops" and g["deadline"].startswith("2027-02-01")
    ws.set_control(g["id"], g["controls"][0]["id"], "accepted")
    assert ws.verify_audit()
    ws.audit[3]["detail"] = "tampered"
    assert not ws.verify_audit()


def test_persistence(tmp_path):
    w = Workspace(tmp_path); w.load_sample(); w.save()
    w2 = Workspace(tmp_path)
    assert w2.summary() == w.summary() and w2.verify_audit()


def test_export_only_validated(ws, tmp_path):
    bad = ws.add_draft("CVE-2022-37434", {"category": "webserver", "field": "cs-uri-stem", "values": ["/api"]})
    out = ws.export(tmp_path)["files"]
    assert "report.md" in out and any(f.startswith("rules/kql/") for f in out) and any(f.startswith("rules/falco/") for f in out)
    assert not any(bad["id"] in f for f in out)


def test_tickets(ws, tmp_path, monkeypatch):
    p = export_tickets(ws.sorted_gaps(), "jira", tmp_path)
    assert "CVE-2021-44228" in p.read_text(encoding="utf-8")
    assert len(json.loads(export_tickets(ws.sorted_gaps(), "github", tmp_path).read_text(encoding="utf-8"))) == 17
    got = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_POST(self):
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(201); self.end_headers(); self.wfile.write(b'{"html_url": "https://example.invalid/1"}')

    srv, base = serve(H)
    monkeypatch.setenv("GITHUB_TOKEN", "x"); monkeypatch.setenv("GITHUB_API_URL", base)
    try:
        g = [ws.gap("CVE-2021-44228")]
        assert push_github(g, "o/r") == ["https://example.invalid/1"] and push_github(g, "o/r") == []
    finally:
        srv.shutdown()
    assert "patchgap" in got[0]["labels"]


# ---------------- agent, cli, ui, bench

def test_offline_agent(ws):
    a = PatchGapAgent(ws, AgentConfig())
    r = a.ask("Tell me about CVE-2021-44228 and show kql")
    assert r.mode == "offline-deterministic" and "PatchGapWeb_CL" in r.answer
    assert "CVE-2023-22515" in a.ask("any earlier exploitation?").answer
    assert "CVE-2022-37434" in a.ask("which are uncovered").answer
    assert a.ask("overview").tool_calls[0].name == "overview"
    assert len(a.call("list_gaps", {"status": "open", "limit": 50})[0]) == 17


def test_agent_tool_loop(ws, monkeypatch):
    a = PatchGapAgent(ws, AgentConfig("k", "http://x", "gpt-4o-mini", "openai-api"))
    replies = iter([
        {"tool_calls": [{"id": "1", "function": {"name": "draft_rule", "arguments": json.dumps(
            {"gap": "CVE-2022-37434", "title": "t", "category": "webserver", "field": "cs-headers", "operator": "contains", "values": ["x-odd-marker"]})}}]},
        {"content": "done"}])
    monkeypatch.setattr(a, "_chat", lambda m: next(replies))
    r = a.ask("draft")
    assert r.answer == "done" and r.tool_calls[0].name == "draft_rule"
    assert ws.gap("CVE-2022-37434")["coverage"] == "llm-draft"


def test_agent_fallback_on_error(ws, monkeypatch):
    a = PatchGapAgent(ws, AgentConfig("k", "http://x", "m", "openai-api"))
    monkeypatch.setattr(a, "_chat", lambda m: (_ for _ in ()).throw(OSError()))
    assert a.ask("overview").mode == "offline-deterministic"


def test_agent_provider_selection(monkeypatch):
    for k in ("GEMINI_API_KEY", "OPENAI_API_KEY", "PATCHGAP_PROVIDER", "PATCHGAP_MODEL", "PATCHGAP_API_BASE"):
        monkeypatch.delenv(k, raising=False)
    assert AgentConfig.from_env().provider == "offline-deterministic"
    monkeypatch.setenv("OPENAI_API_KEY", "o")
    assert AgentConfig.from_env().provider == "offline-deterministic"
    monkeypatch.setenv("GEMINI_API_KEY", "g-secret")
    c = AgentConfig.from_env()
    assert (c.provider, c.model) == ("gemini-api", "gemini-3.5-flash-lite") and "g-secret" not in repr(c)
    monkeypatch.setenv("PATCHGAP_PROVIDER", "openai")
    assert AgentConfig.from_env().provider == "openai-api"


def test_gemini_tool_loop(ws, monkeypatch):
    a = PatchGapAgent(ws, AgentConfig("k", "http://x", "gemini-3.5-flash-lite", "gemini-api"))
    seen = []
    replies = iter([
        {"role": "model", "parts": [{"functionCall": {"name": "list_gaps", "args": {"limit": 2}, "id": "c1"}, "thoughtSignature": "sig"}]},
        {"role": "model", "parts": [{"text": "hidden", "thought": True}, {"text": "done"}]}])

    def gen(contents, *a, **k):
        seen.append(json.loads(json.dumps(contents)))
        return next(replies)
    monkeypatch.setattr(a, "_generate", gen)
    r = a.ask("top gaps")
    assert r.mode == "gemini-api" and r.answer == "done" and r.tool_calls[0].name == "list_gaps"
    assert seen[1][1]["parts"][0]["thoughtSignature"] == "sig"
    assert seen[1][2]["parts"][0]["functionResponse"]["id"] == "c1"


def test_gemini_fallback_on_error(ws, monkeypatch):
    a = PatchGapAgent(ws, AgentConfig("k", "http://x", "gemini-3.5-flash-lite", "gemini-api"))
    monkeypatch.setattr(a, "_generate", lambda c, *a, **k: (_ for _ in ()).throw(OSError()))
    assert a.ask("overview").mode == "offline-deterministic"


def test_gemini_model_fallback(ws, monkeypatch):
    from patchgap import agent as A
    monkeypatch.setattr(A, "_GEMINI_DOWN", {})
    a = PatchGapAgent(ws, AgentConfig("k", "http://x", "gemini-helium", "gemini-api", "low", "gemini-3.5-flash-lite"))

    def gen(contents, model=None, *rest):
        if model == "gemini-helium":
            raise TimeoutError()
        return {"role": "model", "parts": [{"text": "ok"}]}
    monkeypatch.setattr(a, "_generate", gen)
    r = a.ask("overview")
    assert (r.mode, r.model, r.answer) == ("gemini-api", "gemini-3.5-flash-lite", "ok")


def test_cli(tmp_path, capsys):
    h = ["--home", str(tmp_path / "h")]
    for cmd in (["demo"], ["findings", "--scanner", "snyk"], ["gaps"], ["gap", "CVE-2021-44228"], ["validate"], ["replay"],
                ["integrations"], ["intel"], ["export", str(tmp_path / "e")], ["tickets", "jira", "--out", str(tmp_path / "t")],
                ["rescan", "--sample"], ["agent", "--offline", "--ask", "overview"], ["audit"]):
        assert main(h + cmd) == 0, cmd
    assert "VERIFIED" in capsys.readouterr().out
    assert main(h + ["gap", "nope"]) == 2


def test_ui_api(tmp_path):
    from patchgap.ui import create_server
    srv, st = create_server(port=0, home=str(tmp_path))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        s = json.load(urllib.request.urlopen(base + "/api/state"))
        assert s["summary"]["gaps_open"] == 17
        req = urllib.request.Request(base + "/api/rescan", data=b'{"sample": true}', headers={"Content-Type": "application/json"})
        assert len(json.load(urllib.request.urlopen(req))["closed"]) == 4
        assert urllib.request.urlopen(base + "/api/export").read()[:2] == b"PK"
        assert b'<div id="root">' in urllib.request.urlopen(base + "/").read()
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(urllib.request.Request(base + "/api/reset", data=b"{}", headers={"Content-Type": "text/plain"}))
    finally:
        srv.shutdown(); srv.server_close()


def test_benchmark():
    b = run_benchmark(1)
    assert b["validated"] == b["templates"] and b["audit_ok"] and b["detection_rate"] == 1.0


@pytest.mark.skipif(not os.environ.get("PATCHGAP_LIVE_TRIVY"), reason="set PATCHGAP_LIVE_TRIVY=1 to run live Trivy")
def test_live_trivy(tmp_path):
    (tmp_path / "requirements.txt").write_text("pyyaml==5.3\n")
    r = S.run_trivy("fs", str(tmp_path), "a")
    assert any(f.cve == "CVE-2020-14343" for f in r.findings)
