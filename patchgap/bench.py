"""Benchmark for rule validation, replay throughput and the full pipeline."""

from __future__ import annotations

import random
import statistics
import time
from typing import Any

from . import rules as R
from . import templates as T
from .engine import CompiledRule
from .workspace import SAMPLE, Workspace, load_events


def _variants(e: dict[str, Any]) -> list[dict[str, Any]]:
    """Case and context variations of an attack-like event."""
    out = [e]
    if e.get("category") == "webserver":
        v = dict(e)
        for k in ("cs-user-agent", "cs-referer", "cs-cookie", "cs-headers", "cs-content-type", "cs-uri-query"):
            if v.get(k):
                v[k] = v[k].upper()
        out.append(v)
        w = dict(e)
        if w.get("cs-uri-query"):
            w["cs-uri-query"] = "lang=en&" + w["cs-uri-query"] + "&ref=home"
        if w.get("cs-cookie"):
            w["cs-cookie"] = "theme=dark; " + w["cs-cookie"]
        out.append(w)
    else:
        out.append(dict(e, timestamp="2026-12-01T00:00:00Z"))
    return out


def generated_benign(n: int = 500, seed: int = 11) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    words = ["orders", "users", "catalog", "search", "invoice", "report", "select", "status", "script", "module", "class", "setup"]
    out = []
    for i in range(n):
        kind = i % 5
        if kind < 3:
            path = "/" + "/".join(rng.sample(words, 2)) + f"/{rng.randrange(1000)}"
            q = f"q={rng.choice(words)}+{rng.choice(words)}&page={rng.randrange(50)}"
            out.append(T.web(path, query=q, method=rng.choice(["GET", "GET", "POST", "PUT"]),
                             cookie=f"session={rng.getrandbits(32):x}", headers=f"X-Request-Id: {rng.getrandbits(24):x}",
                             content_type=rng.choice(["", "application/json", "text/plain"])))
        elif kind == 3:
            parent = rng.choice(["/usr/bin/java", "/usr/bin/node", "/usr/bin/python3", "/usr/sbin/sshd"])
            child = rng.choice(["/usr/bin/java", "/usr/bin/node", "/usr/bin/python3", "/usr/bin/git"])
            out.append(T.proc(parent, child, f"{child} --task {i}"))
        else:
            out.append(T.net(rng.choice(["/usr/bin/java", "/usr/bin/node"]), rng.choice([443, 5432, 6379, 8080, 9092])))
    return out


def run_benchmark(runs: int = 1) -> dict[str, Any]:
    templates = T.CURATED + list(T.CLASS_TEMPLATES.values())
    extra = generated_benign()
    rows, build_ms = [], []
    for t in templates:
        cve = (t["cves"] or ["CVE-0000-0000"])[0]
        t0 = time.perf_counter()
        r = R.build_rule(t, cve)
        v = R.validate(r)
        build_ms.append((time.perf_counter() - t0) * 1000)
        c = CompiledRule(r["sigma"])
        atk = [x for e in t["attacks"] for x in _variants(e)]
        det = sum(c.matches(e) for e in atk)
        fp_extra = sum(c.matches(e) for e in extra)
        rows.append({"template": t["key"], "cves": t["cves"], "category": r["category"], "validated": v["passed"],
                     "attacks": len(atk), "detected": det, "benign": v["benign"] + len(extra),
                     "false_positives": v["false_positives"] + fp_extra,
                     "formats": [f for f in ("sigma", "kql", "spl", "falco") if r["formats"].get(f)]})

    events = load_events(SAMPLE / "logs" / "history.jsonl")
    pipe, rep = [], []
    ws = None
    for _ in range(max(1, runs)):
        ws = Workspace(persist=False)
        t0 = time.perf_counter()
        ws.load_sample(validate=True, replay=False)
        pipe.append((time.perf_counter() - t0) * 1000)
        t0 = time.perf_counter()
        ws.replay(events, "bench")
        rep.append((time.perf_counter() - t0) * 1000)
    assert ws is not None
    s = ws.summary()
    evals = sum(p["events"] * sum(1 for r in ws.gaps[p["gap"]]["rules"] if r["status"] == "validated")
                for p in ws.replay_summary["per_gap"])
    rep_med = statistics.median(rep)
    A = sum(r["attacks"] for r in rows)
    D = sum(r["detected"] for r in rows)
    B = sum(r["benign"] for r in rows)
    F = sum(r["false_positives"] for r in rows)
    return {
        "runs": max(1, runs), "templates": len(rows), "validated": sum(r["validated"] for r in rows),
        "attacks": A, "detected": D, "detection_rate": round(D / A, 4),
        "benign": B, "false_positives": F, "fp_rate": round(F / B, 6),
        "build_ms_p50": round(statistics.median(build_ms), 2),
        "build_ms_p95": round(sorted(build_ms)[int(0.95 * (len(build_ms) - 1))], 2),
        "pipeline_ms": round(statistics.median(pipe), 1),
        "replay_ms": round(rep_med, 1), "replay_events": len(events), "replay_evaluations": evals,
        "evaluations_per_sec": round(evals / (rep_med / 1000)),
        "sample": s, "audit_ok": ws.verify_audit(), "audit_entries": len(ws.audit), "rows": rows,
    }
