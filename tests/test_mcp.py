import json
import os
import sys

import pytest

from patchgap import mcp_server as M
from patchgap import platform_compat as PC
from patchgap import scanners as S
from patchgap.cli import main
from patchgap.intel import Intel
from patchgap.workspace import SAMPLE, Workspace

SC = SAMPLE / "scans"


@pytest.fixture(scope="module")
def sample_home(tmp_path_factory):
    home = tmp_path_factory.mktemp("mcp")
    M.PatchGapTools(home).load_sample_workspace()
    return home


@pytest.fixture()
def tools(sample_home):
    return M.PatchGapTools(sample_home, read_only=True)


def test_summary(tools):
    s = tools.workspace_summary()
    assert s["findings"] == 31 and s["gaps_open"] == 17 and s["audit_ok"] and s["read_only"]
    assert sum(s["severity"].values()) == 31


def test_list_findings_filters_and_pages(tools):
    page = tools.list_findings(limit=5)
    assert page["total"] == 31 and len(page["items"]) == 5 and page["next_offset"] == 5
    assert tools.list_findings(limit=1000)["limit"] == M.MAX_LIMIT
    assert tools.list_findings(offset=1000)["items"] == []
    assert all(f["severity"] == "critical" for f in tools.list_findings(severity="critical")["items"])
    assert all("grype" in f["scanners"] for f in tools.list_findings(scanner="grype")["items"])
    assert all(f["asset"] == "checkout-api" for f in tools.list_findings(asset="checkout-api")["items"])
    assert tools.list_findings(kev_only=True)["total"] == 11
    assert all(f["epss"] >= 0.9 for f in tools.list_findings(min_epss=0.9)["items"])
    assert tools.list_findings(min_scanners=2)["total"] == 5
    assert tools.list_findings(query="cve-2021-44228")["total"] == 1
    assert all(f["kind"] == "secret" for f in tools.list_findings(kind="secret")["items"])


def test_get_finding_sources(tools):
    f = tools.get_finding("CVE-2021-44228")
    assert {s["scanner"] for s in f["sources"]} == {"grype", "osv-scanner", "snyk", "trivy"}
    assert f["coverage"]["level"] == "cve-specific" and f["gap"].startswith("G-")
    assert tools.get_finding(f["id"])["vuln_id"] == "CVE-2021-44228"
    with pytest.raises(KeyError):
        tools.get_finding("CVE-1999-0001")


def test_gaps_rules_controls(tools):
    assert tools.list_gaps()["total"] == 17
    assert tools.list_gaps(status="uncovered")["total"] == 4
    assert tools.list_gaps(coverage="none")["total"] == 4
    g = tools.get_gap("CVE-2021-44228")
    assert g["coverage"] == "cve-specific" and len(g["rules"]) == 2 and g["controls"]
    rules = tools.list_rules(gap=g["id"])
    assert rules["total"] == 2 and tools.list_rules(status="validated")["total"] == 15
    rid = rules["items"][0]["id"]
    assert "PatchGapWeb_CL" in tools.get_rule(rid, "kql")["body"]
    with pytest.raises(ValueError):
        tools.get_rule(rid, "falco")
    assert tools.list_controls()["total"] == 38
    c = tools.list_controls(gap=g["id"], include_manifest=True)
    assert c["items"][0]["manifest"] and c["limit"] == 10


def test_coverage_and_intel(tools):
    c = tools.coverage_summary()
    assert sum(c["open_gaps"].values()) == 17 and c["library"]["cve_specific_cves"] > 0
    assert tools.coverage_summary("CVE-2021-44228")["level"] == "cve-specific"
    i = tools.lookup_intel("cve-2021-44228")
    assert i["kev"] and i["epss"] > 0.9
    assert tools.lookup_intel()["feed"]["kev_count"] > 0
    with pytest.raises(ValueError):
        tools.lookup_intel("nope")


def test_integrations_hide_secrets(tools, monkeypatch):
    monkeypatch.setenv("SNYK_TOKEN", "snyk-secret-value")
    st = tools.integration_status()
    names = {s["name"]: s for s in st["scanners"]}
    assert "repo" not in names["trivy"]["scan_modes"] and names["sarif"]["scan_modes"] == []
    assert "snyk-secret-value" not in json.dumps(st)


def test_read_only_blocks_writes(tools):
    for fn, args in [(tools.load_sample_workspace, ()), (tools.refresh_intel, ()), (tools.open_gaps, ()),
                     (tools.import_report, ("x.json", "a")), (tools.run_scan, ("trivy", "fs", ".", "a"))]:
        with pytest.raises(PermissionError):
            fn(*args)


def test_import_and_open(tmp_path):
    t = M.PatchGapTools(tmp_path / "h")
    r = t.import_report(str(SC / "checkout-snyk.json"), "svc")
    assert r["scanner"] == "snyk" and r["imported"] == 4
    assert t.open_gaps(cve="CVE-2021-44228")["opened"] == 1
    assert t.get_gap("CVE-2021-44228")["status"] == "covered"
    assert Workspace(tmp_path / "h").verify_audit()
    with pytest.raises(ValueError, match="replace_existing"):
        t.load_sample_workspace()
    assert t.load_sample_workspace(replace_existing=True)["dataset"] == "sample"
    bad = tmp_path / "bad.json"
    bad.write_text('{"vulnerabilities": [1]}', encoding="utf-8")
    with pytest.raises(S.ScannerError):
        t.import_report(str(bad), "svc")


def test_allow_root(tmp_path):
    t = M.PatchGapTools(tmp_path / "h", allow_roots=[tmp_path])
    with pytest.raises(PermissionError):
        t.import_report(str(SC / "checkout-snyk.json"), "a")
    with pytest.raises(ValueError):
        t.import_report("//server/share/x.json", "a")


def test_run_scan_validates_targets(tmp_path, monkeypatch):
    t = M.PatchGapTools(tmp_path / "h")
    calls = []

    def fake(mode, target, asset, **kw):
        calls.append((mode, target, kw))
        return S.ScanResult("trivy", asset, target, [], origin="live")

    monkeypatch.setattr(M.adapters.get("trivy"), "run", fake)
    assert t.run_scan("trivy", "fs", str(tmp_path), "a")["findings"] == 0
    assert calls[0][1] == str(tmp_path.resolve()) and calls[0][2]["timeout"] == t.scan_timeout
    t.run_scan("trivy", "image", "nginx:1.27", "a")
    for mode, target in [("repo", "https://example.com/x"), ("fs", "--help"), ("image", "--config=x"),
                         ("image", "nginx; rm -rf /"), ("image", "dir:/etc"), ("fs", str(tmp_path / "missing"))]:
        with pytest.raises(ValueError):
            t.run_scan("trivy", mode, target, "a")
    assert len(calls) == 2


def test_refresh_intel(tmp_path, monkeypatch):
    monkeypatch.setattr(Intel, "refresh", staticmethod(lambda dest: Intel.load()))
    t = M.PatchGapTools(tmp_path)
    assert t.refresh_intel()["feed"]["kev_count"] > 0


def test_redaction(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "my-gemini-key")
    out = M.clean({"a": "key my-gemini-key and AKIA" + "ABCDEFGHIJKLMNOP", "b": "x\x1b[31m" + "y" * 1000})
    assert "my-gemini-key" not in out["a"] and "AKIA" not in out["a"]
    assert "\x1b" not in out["b"] and len(out["b"]) == 601


def test_picks_up_external_changes(tmp_path):
    t = M.PatchGapTools(tmp_path)
    assert t.workspace_summary()["findings"] == 0
    w = Workspace(tmp_path)
    w.ingest(S.import_scan(SC / "checkout-snyk.json", "a"))
    w.save()
    assert t.workspace_summary()["findings"] == 4


def test_windows_encodings(tmp_path):
    text = (SC / "checkout-snyk.json").read_text(encoding="utf-8")
    for enc in ("utf-16", "utf-8-sig"):
        p = tmp_path / f"{enc}.json"
        p.write_text(text, encoding=enc)
        assert len(S.import_scan(p, "a").findings) == 4


def test_platform_helpers(tmp_path, monkeypatch):
    assert PC.safe_filename("nginx:1.27/x") == "nginx_1.27_x"
    with pytest.raises(ValueError):
        PC.check_command(["snyk.cmd", "test", "a&calc"])
    PC.check_command(["snyk.exe", "test", "a&b"])
    r = PC.run_quiet([sys.executable, "-c", "import sys; sys.stdout.buffer.write('é'.encode()); sys.stdin.read()"], 30)
    assert r.stdout == "é"
    monkeypatch.setenv("PATCHGAP_X_BIN", "custom")
    assert PC.find_binary("x", "PATCHGAP_X_BIN") == "custom"


def test_export_windows_safe_names(tmp_path):
    w = Workspace(tmp_path / "h")
    w.ingest(S.import_scan(SC / "checkout-snyk.json", "nginx:1.27"))
    w.open_gaps(only=["CVE-2021-44228"])
    w.validate_all()
    files = w.export(tmp_path / "out")["files"]
    assert any("nginx_1.27" in f for f in files) and not any(":" in f for f in files)


def test_missing_sdk_message(monkeypatch, capsys, tmp_path):
    monkeypatch.setitem(sys.modules, "mcp.server.mcpserver", None)
    assert main(["--home", str(tmp_path), "mcp"]) == 2
    assert "[mcp]" in capsys.readouterr().err


def _payload(res):
    return json.loads(res.content[0].text)


def test_mcp_protocol_in_process(sample_home):
    mcp = pytest.importorskip("mcp")
    import anyio

    async def go():
        async with mcp.Client(M.build_server(M.PatchGapTools(sample_home))) as c:
            listed = {t.name: t for t in (await c.list_tools()).tools}
            assert set(listed) == set(M.READ_TOOLS + M.WRITE_TOOLS)
            assert listed["list_findings"].annotations.read_only_hint
            assert all(listed[n].description.startswith("STATE-CHANGING") for n in M.WRITE_TOOLS)
            res = await c.call_tool("list_findings", {"kev_only": True, "limit": 3})
            assert not res.is_error and len(_payload(res)["items"]) == 3
            err = await c.call_tool("get_gap", {"ref": "nope"})
            assert err.is_error and "No patch gap" in err.content[0].text
        async with mcp.Client(M.build_server(M.PatchGapTools(sample_home, read_only=True))) as c:
            assert {t.name for t in (await c.list_tools()).tools} == set(M.READ_TOOLS)

    anyio.run(go)


@pytest.mark.parametrize("args", [["-m", "patchgap.mcp_server"], ["-m", "patchgap", "mcp"]])
def test_mcp_stdio(tmp_path, args):
    mcp = pytest.importorskip("mcp")
    import anyio
    from mcp.client.stdio import StdioServerParameters

    home = str(tmp_path / "h")
    argv = [*args, "--home", home] if args[1] == "patchgap.mcp_server" else ["-m", "patchgap", "--home", home, "mcp"]
    root = os.path.dirname(os.path.dirname(os.path.abspath(M.__file__)))
    params = StdioServerParameters(command=sys.executable, args=argv, cwd=str(tmp_path), env={"PYTHONPATH": root})

    async def go():
        with anyio.fail_after(120):
            async with mcp.Client(params, mode="legacy") as c:
                res = await c.call_tool("load_sample_workspace", {})
                assert not res.is_error and _payload(res)["findings"] == 31
                res = await c.call_tool("list_gaps", {"limit": 2})
                assert _payload(res)["total"] == 17

    anyio.run(go)

def test_config_merge(tmp_path):
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("mcp_config", Path(__file__).resolve().parent.parent / "scripts" / "mcp_config.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    cfg = tmp_path / "mcp.json"
    cfg.write_text('{"theme": "x", "mcpServers": {"other": {"command": "o"}}}', encoding="utf-8")
    key, server = mod.entry("cursor", "python.exe", "ws", True)
    assert server["args"][-1] == "--read-only"
    backup = mod.merge(cfg, key, server)
    data = json.loads(cfg.read_text(encoding="utf-8"))
    assert backup.exists() and data["theme"] == "x" and set(data["mcpServers"]) == {"other", "patchgap"}
    with pytest.raises(SystemExit):
        mod.merge(cfg, key, server)
    mod.merge(cfg, key, server, force=True)
    assert mod.entry("vscode", "p", "w")[0] == "servers"
    cfg.write_text("// comment", encoding="utf-8")
    with pytest.raises(SystemExit):
        mod.merge(cfg, key, server)
