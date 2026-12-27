"""Detection rule drafting, format conversion and validation."""

from __future__ import annotations

import copy
import hashlib
import re
import uuid
from typing import Any

import yaml

from . import templates as tpl
from .engine import CompiledRule, RuleError
from .findings import Finding

# Field mapping into Microsoft Sentinel tables.
SENTINEL = {
    "webserver": ("PatchGapWeb_CL", {
        "cs-method": "Method_s", "cs-uri-stem": "UriStem_s", "cs-uri-query": "UriQuery_s",
        "cs-user-agent": "UserAgent_s", "cs-referer": "Referer_s", "cs-cookie": "Cookie_s",
        "cs-content-type": "ContentType_s", "cs-headers": "Headers_s", "sc-status": "Status_d", "c-ip": "ClientIP_s",
    }),
    "process_creation": ("DeviceProcessEvents", {
        "Image": "FolderPath", "ParentImage": "InitiatingProcessFolderPath",
        "CommandLine": "ProcessCommandLine", "User": "AccountName",
    }),
    "network_connection": ("DeviceNetworkEvents", {
        "Image": "InitiatingProcessFolderPath", "DestinationPort": "RemotePort", "DestinationIp": "RemoteIP",
    }),
}
SPLUNK_SOURCETYPE = {"webserver": "access_combined", "process_creation": "sysmon_linux:process", "network_connection": "sysmon_linux:network"}
FALCO_FIELDS = {
    "process_creation": ("evt.type in (execve, execveat)", {
        "Image": "proc.exepath", "ParentImage": "proc.pexepath", "CommandLine": "proc.cmdline", "User": "user.name"}),
    "network_connection": ("evt.type = connect and fd.typechar in (4, 6)", {
        "Image": "proc.exepath", "DestinationPort": "fd.sport", "DestinationIp": "fd.sip"}),
}
ALLOWED_FIELDS = {cat: set(m) for cat, (_, m) in SENTINEL.items()}


def benign_corpus() -> list[dict[str, Any]]:
    """Ordinary traffic every rule must stay quiet on."""
    w, p, n = tpl.web, tpl.proc, tpl.net
    paths = ["/", "/index.html", "/api/v1/orders", "/api/v1/users/42", "/static/js/app.4f2a.js", "/login",
             "/checkout", "/search", "/healthz", "/favicon.ico", "/blog/2026/release-notes", "/account/settings"]
    events = [w(x) for x in paths]
    events += [
        w("/search", query="q=red+shoes&sort=price"), w("/api/v1/orders", query="page=3&limit=50"),
        w("/login", method="POST", content_type="application/x-www-form-urlencoded"),
        w("/api/v1/orders", method="POST", content_type="application/json", headers="X-Request-Id: 9f1c"),
        w("/account", cookie="session=abc123; theme=dark"), w("/", referer="https://www.google.com/"),
        w("/healthz", ua="kube-probe/1.30"), w("/api/v1/items", ua="python-requests/2.32.3"),
        w("/files/report.final.v2.pdf"), w("/wiki/C++_guide", query="section=2.1"),
        w("/api/v1/orders/7", method="PUT", content_type="application/json"),
        w("/missing", status=404), w("/oauth/callback", query="code=xyz&state=abc"),
        w("/pricing", query="currency=USD&amount=$25"), w("/docs/sql", query="topic=select-statements"),
        w("/upload", method="POST", content_type="multipart/form-data; boundary=xYz"),
        p("/usr/lib/systemd/systemd", "/usr/bin/java", "java -jar app.jar"),
        p("/bin/bash", "/usr/bin/ls", "ls -la", user="alice"),
        p("/usr/bin/node", "/usr/bin/node", "node worker.js"),
        p("/usr/sbin/cron", "/bin/sh", "sh -c run-parts", user="root"),
        p("/usr/sbin/sshd", "/bin/bash", "-bash", user="bob"),
        p("/usr/bin/python3", "/usr/bin/python3", "python3 -m worker"),
        n("/usr/bin/java", 5432, "10.0.2.15"), n("/usr/bin/node", 6379, "10.0.2.20"),
        n("/usr/bin/python3", 443, "192.0.2.80"), n("/usr/sbin/chronyd", 123, "192.0.2.1"),
    ]
    return events


def to_sigma(t: dict[str, Any], cve: str) -> dict[str, Any]:
    rid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"patchgap/{t['key']}/{cve}"))
    tags = list(t.get("attack_tags", []))
    if cve:
        tags.append("cve." + cve[4:].replace("-", "."))
    return {
        "title": f"{t['title']} ({cve})" if cve else t["title"],
        "id": rid,
        "status": "experimental",
        "description": (t.get("note") or f"Temporary detection coverage for {cve} while the patch is pending."),
        "author": "PatchGap",
        "references": [f"https://nvd.nist.gov/vuln/detail/{cve}"] if cve else [],
        "tags": tags,
        "logsource": dict(t["logsource"]),
        "detection": copy.deepcopy(t["detection"]),
        "falsepositives": ["Authorized vulnerability scanners", "Legitimate application behavior matching this pattern"],
        "level": t.get("level", "medium"),
    }


def _pysigma(sigma: dict[str, Any]) -> tuple[str, str]:
    from sigma.backends.kusto import KustoBackend
    from sigma.backends.splunk import SplunkBackend
    from sigma.collection import SigmaCollection
    from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
    from sigma.processing.transformations import FieldMappingTransformation

    cat = sigma["logsource"]["category"]
    table, mapping = SENTINEL[cat]
    doc = yaml.safe_dump(sigma, sort_keys=False)
    spl = SplunkBackend().convert(SigmaCollection.from_yaml(doc))[0]
    pipe = ProcessingPipeline(items=[ProcessingItem(FieldMappingTransformation(mapping))])
    kql = KustoBackend(processing_pipeline=pipe).convert(SigmaCollection.from_yaml(doc))[0]
    return f"{table}\n| where {kql}", f'index=* sourcetype="{SPLUNK_SOURCETYPE[cat]}" {spl}'


def to_falco(sigma: dict[str, Any]) -> str | None:
    cat = sigma["logsource"]["category"]
    if cat not in FALCO_FIELDS:
        return None
    base, fmap = FALCO_FIELDS[cat]
    det = sigma["detection"]
    sels: dict[str, str] = {}
    for name, sel in det.items():
        if name == "condition":
            continue
        if not isinstance(sel, dict):
            return None
        parts = []
        for key, vals in sel.items():
            field, *mods = key.split("|")
            if field not in fmap or "re" in mods:
                return None
            op = next((m for m in ("contains", "startswith", "endswith") if m in mods), "=")
            vals = vals if isinstance(vals, list) else [vals]
            ff = fmap[field]
            if op == "=" and len(vals) > 1 and "all" not in mods:
                parts.append(f"{ff} in ({', '.join(str(v) if isinstance(v, int) else chr(34) + str(v) + chr(34) for v in vals)})")
                continue
            fop = "icontains" if op == "contains" else op
            items = [f'{ff} {fop} "{v}"' if not isinstance(v, int) else f"{ff} {fop} {v}" for v in vals]
            joined = (" and " if "all" in mods else " or ").join(items)
            parts.append(f"({joined})" if len(items) > 1 else joined)
        sels[name] = " and ".join(parts)
    cond = det["condition"]
    m = re.fullmatch(r"(1|all) of (\w+)\*", cond)
    if m:
        names = [n for n in sels if n.startswith(m.group(2))]
        cond = (" or " if m.group(1) == "1" else " and ").join(names)
    elif " of " in cond:
        return None
    expr = re.sub(r"[A-Za-z_]\w*", lambda x: f"({sels[x.group(0)]})" if x.group(0) in sels else x.group(0), cond)
    out = ("%proc.exepath spawned by %proc.pexepath (cmd=%proc.cmdline)" if cat == "process_creation"
           else "%proc.exepath connected to %fd.sip:%fd.sport")
    rule = [{"rule": sigma["title"], "desc": sigma["description"], "condition": f"{base} and ({expr})",
             "output": f"{sigma['title']}: {out}",
             "priority": {"critical": "CRITICAL", "high": "WARNING"}.get(sigma["level"], "NOTICE"),
             "tags": ["patchgap"] + [t for t in sigma["tags"] if t.startswith("cve.")]}]
    return yaml.safe_dump(rule, sort_keys=False, width=1000)


def render_formats(sigma: dict[str, Any]) -> dict[str, Any]:
    formats: dict[str, Any] = {"sigma": yaml.safe_dump(sigma, sort_keys=False, width=1000)}
    try:
        formats["kql"], formats["spl"] = _pysigma(sigma)
        formats["conversion"] = "pySigma"
    except Exception as e:  # noqa: BLE001
        formats["kql"] = formats["spl"] = ""
        formats["conversion"] = f"failed: {e}"
    formats["falco"] = to_falco(sigma) or ""
    return formats


def validate(rule: dict[str, Any]) -> dict[str, Any]:
    """Run the rule through the engine against attack-like and benign events."""
    try:
        compiled = CompiledRule(rule["sigma"])
    except RuleError as e:
        res = {"passed": False, "error": str(e), "attacks": 0, "detected": 0, "benign": 0, "false_positives": 0}
        rule["validation"], rule["status"] = res, "failed"
        return res
    attacks = rule["tests"]["attacks"]
    benign = list(rule["tests"]["benign"]) + benign_corpus()
    detected = sum(compiled.matches(e) for e in attacks)
    fps = [e for e in benign if compiled.matches(e)]
    converted = rule["formats"].get("conversion") == "pySigma"
    passed = bool(attacks) and detected == len(attacks) and not fps and converted
    res = {"passed": passed, "attacks": len(attacks), "detected": detected, "benign": len(benign),
           "false_positives": len(fps), "detection_rate": round(detected / len(attacks), 4) if attacks else 0.0,
           "fp_rate": round(len(fps) / len(benign), 4), "fp_examples": fps[:3], "converted": converted}
    rule["validation"] = res
    rule["status"] = "validated" if passed else "failed"
    return res


def build_rule(t: dict[str, Any], cve: str, origin: str = "curated") -> dict[str, Any]:
    sigma = to_sigma(t, cve)
    return {"id": "R-" + hashlib.sha1(sigma["id"].encode()).hexdigest()[:8], "template": t["key"], "cve": cve,
            "title": sigma["title"], "origin": origin, "confidence": t.get("confidence", "medium"),
            "category": sigma["logsource"]["category"], "sigma": sigma, "formats": render_formats(sigma),
            "tests": {"attacks": copy.deepcopy(t["attacks"]), "benign": copy.deepcopy(t["benign"])},
            "status": "draft", "validation": None}


def coverage_for(f: Finding, extra_cwes: list[str] | None = None) -> dict[str, Any]:
    """Pick templates for a finding. Returns an explicit no-coverage reason when none fit."""
    cve = f.cve
    if cve in tpl.BY_CVE:
        ts = tpl.BY_CVE[cve]
        return {"level": "cve-specific", "origin": "curated", "templates": ts, "reason": ""}
    if cve in tpl.NO_COVERAGE:
        return {"level": "none", "origin": "", "templates": [], "reason": tpl.NO_COVERAGE[cve]}
    for cwe in list(f.cwes) + list(extra_cwes or []):
        cls = tpl.CWE_CLASS.get(cwe)
        if cls:
            return {"level": "class-generic", "origin": f"class:{cwe}", "templates": [tpl.CLASS_TEMPLATES[cls]],
                    "reason": f"No CVE-specific template; using a generic {cls} pattern for {cwe}."}
    return {"level": "none", "origin": "", "templates": [],
            "reason": "No curated template for this CVE and no supported vulnerability class. PatchGap will not invent a rule."}


def controls_for(f: Finding, cov: dict[str, Any], asset: dict[str, Any]) -> list[dict[str, Any]]:
    raw: list[dict[str, Any]] = []
    for t in cov["templates"]:
        raw.extend(t["controls"])
    raw.extend(tpl.NO_COVERAGE_CONTROLS.get(f.cve, []))
    if not raw:
        if asset.get("exposure") == "internet":
            raw.append(tpl.C("network", "Reduce exposure", "Place the service behind a VPN or an IP allowlist until patched.",
                             {"restrict_ingress_ports": [443]}))
        else:
            raw.append(tpl.C("network", "Segment the asset", "Limit which internal services can reach this asset.",
                             {"restrict_ingress_ports": [443]}))
        if asset.get("platform") == "kubernetes":
            raw.append(tpl.admit())
    out, seen = [], set()
    for c in raw:
        k = (c["kind"], c["title"])
        if k in seen:
            continue
        seen.add(k)
        if c["kind"] == "admission" and asset.get("platform") not in ("kubernetes", ""):
            continue
        cid = "C-" + hashlib.sha1(f"{f.asset}|{f.cve}|{k}".encode()).hexdigest()[:8]
        out.append({"id": cid, "kind": c["kind"], "title": c["title"], "detail": c["detail"],
                    "status": "proposed", "manifest": control_manifest(c, f.cve, asset)})
    return out


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", s.lower()).strip("-")


def control_manifest(c: dict[str, Any], cve: str, asset: dict[str, Any]) -> str:
    spec = c.get("spec") or {}
    name = _slug(f"patchgap-{asset.get('id', 'asset')}-{cve}")[:63]
    app = _slug(asset.get("id", "asset"))
    if c["kind"] == "waf" and spec.get("values"):
        rx = "|".join(re.escape(v.lower()).replace('"', "\\x22") for v in spec["values"])
        rid = 9000000 + int(hashlib.sha1(f"{cve}{app}".encode()).hexdigest()[:5], 16) % 900000
        return (f"# ModSecurity / OWASP CRS virtual patch for {cve}\n"
                f'SecRule {spec["where"]} "@rx (?:{rx})" \\\n'
                f'    "id:{rid},phase:2,deny,status:403,log,t:none,t:lowercase,msg:\'PatchGap {cve}\',tag:\'patchgap\'"\n')
    if c["kind"] == "network" and spec:
        meta = {"name": name, "labels": {"patchgap/cve": cve}}
        pol: dict[str, Any] = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": meta,
                               "spec": {"podSelector": {"matchLabels": {"app": app}}}}
        if "restrict_ingress_ports" in spec:
            pol["spec"]["policyTypes"] = ["Ingress"]
            pol["spec"]["ingress"] = [{"from": [{"namespaceSelector": {"matchLabels": {"patchgap/trusted": "true"}}}],
                                       "ports": [{"protocol": "TCP", "port": p} for p in spec["restrict_ingress_ports"]]}]
        else:
            pol["spec"]["policyTypes"] = ["Egress"]
            pol["spec"]["egress"] = [
                {"to": [{"namespaceSelector": {}}], "ports": [{"protocol": "UDP", "port": 53}]},
                {"to": [{"ipBlock": {"cidr": "10.0.0.0/8", "except": [spec["deny_egress_cidr"]] if "deny_egress_cidr" in spec else []}}]},
            ]
            if not pol["spec"]["egress"][1]["to"][0]["ipBlock"]["except"]:
                del pol["spec"]["egress"][1]["to"][0]["ipBlock"]["except"]
        return f"# {c['detail']}\n" + yaml.safe_dump(pol, sort_keys=False)
    if c["kind"] == "admission":
        image = asset.get("image") or f"registry.example.com/{app}:affected"
        pol = {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy",
               "metadata": {"name": name, "labels": {"patchgap/cve": cve}},
               "spec": {"validationFailureAction": "Enforce", "background": True, "rules": [{
                   "name": "block-affected-image",
                   "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
                   "validate": {"message": f"Image affected by {cve} is temporarily blocked by PatchGap.",
                                "deny": {"conditions": {"any": [{"key": image, "operator": "AnyIn",
                                                                  "value": "{{ request.object.spec.containers[].image }}"}]}}}}]}}
        return yaml.safe_dump(pol, sort_keys=False)
    return f"# {c['title']}\n# {c['detail']}\n"


def llm_template(spec: dict[str, Any]) -> dict[str, Any]:
    """Turn a constrained LLM proposal into a template. Rejects anything outside the supported shape."""
    cat = spec.get("category")
    if cat not in ALLOWED_FIELDS:
        raise RuleError(f"Unsupported log category {cat!r}")
    field = spec.get("field")
    if field not in ALLOWED_FIELDS[cat]:
        raise RuleError(f"Unsupported field {field!r} for {cat}")
    op = spec.get("operator", "contains")
    if op not in ("contains", "startswith", "endswith", "equals"):
        raise RuleError(f"Unsupported operator {op!r}")
    values = [str(v).strip() for v in spec.get("values") or [] if str(v).strip()]
    if not values or len(values) > 8 or any(len(v) < 4 or len(v) > 80 or "*" in v or "?" in v for v in values):
        raise RuleError("Indicator values must be 1-8 literal strings of 4-80 characters")
    key = field if op == "equals" else f"{field}|{op}"
    base = {"webserver": tpl.web("/"), "process_creation": tpl.proc("/usr/bin/app", "/usr/bin/app"),
            "network_connection": tpl.net("/usr/bin/app", 443)}[cat]
    attacks = []
    for v in values:
        e = dict(base)
        e[field] = {"contains": f"x{v}x", "startswith": f"{v}x", "endswith": f"x{v}", "equals": v}[op]
        attacks.append(e)
    benign = [dict(base, **{field: v[: max(1, len(v) // 2)]}) for v in values]
    logsource = {"webserver": tpl.WEB, "process_creation": tpl.PROC, "network_connection": tpl.NET}[cat]
    return tpl.T("llm-" + hashlib.sha1(repr((cat, field, op, values)).encode()).hexdigest()[:6],
                 str(spec.get("title") or "LLM-drafted detection")[:80], [], logsource,
                 {"selection": {key: values}, "condition": "selection"}, attacks, benign, [],
                 level="medium", confidence="low", note=str(spec.get("rationale") or "")[:300])
