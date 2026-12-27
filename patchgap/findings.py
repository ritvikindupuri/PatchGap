"""Normalized finding model and cross-scanner deduplication."""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

SEVERITIES = ["critical", "high", "medium", "low", "unknown"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def norm_severity(value: Any, cvss: float | None = None) -> str:
    s = str(value or "").strip().lower()
    if s in SEV_RANK:
        return s
    if s in ("moderate", "warning"):
        return "medium"
    if s == "error":
        return "high"
    if s in ("note", "info", "none"):
        return "low"
    if cvss is not None:
        return "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"
    return "unknown"


def find_cve(*values: Any) -> str:
    for v in values:
        if isinstance(v, (list, tuple)):
            for item in v:
                c = find_cve(item)
                if c:
                    return c
        elif v:
            m = CVE_RE.search(str(v))
            if m:
                return m.group(0).upper()
    return ""


def norm_package(name: str) -> str:
    n = (name or "").strip().lower()
    # Maven coordinates and Debian source/binary prefixes differ between scanners.
    if ":" in n:
        n = n.split(":")[-1]
    if "/" in n and not n.startswith("@"):
        n = n.split("/")[-1]
    return n.replace("_", "-")


@dataclass
class Finding:
    vuln_id: str
    title: str
    severity: str
    asset: str
    kind: str = "vulnerability"  # vulnerability | code | misconfig | secret
    cve: str = ""
    cvss: float | None = None
    package: str = ""
    version: str = ""
    fixed_version: str = ""
    cwes: list[str] = field(default_factory=list)
    location: str = ""
    description: str = ""
    sources: list[dict[str, str]] = field(default_factory=list)

    @property
    def key(self) -> str:
        if self.cve:
            parts = [self.asset, self.cve, norm_package(self.package)]
        elif self.kind == "code" and self.cwes:
            parts = [self.asset, "code", self.cwes[0], self.location]
        else:
            parts = [self.asset, self.kind, self.vuln_id, norm_package(self.package) or self.location]
        return "|".join(parts)

    @property
    def id(self) -> str:
        return "F-" + hashlib.sha1(self.key.encode()).hexdigest()[:8]

    @property
    def scanners(self) -> list[str]:
        return sorted({s["scanner"] for s in self.sources})

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["id"] = self.id
        d["scanners"] = self.scanners
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Finding":
        known = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        return cls(**known)


def merge_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Collapse duplicate reports of the same issue on the same asset, keeping every source."""
    merged: dict[str, Finding] = {}
    for f in findings:
        cur = merged.get(f.key)
        if cur is None:
            cur = Finding.from_dict(f.to_dict())
            cur.sources = [dict(s) for s in f.sources]
            cur.cwes = list(f.cwes)
            merged[f.key] = cur
            continue
        for s in f.sources:
            if s not in cur.sources:
                cur.sources.append(dict(s))
        if SEV_RANK[f.severity] < SEV_RANK[cur.severity]:
            cur.severity = f.severity
        if f.cvss is not None and (cur.cvss is None or f.cvss > cur.cvss):
            cur.cvss = f.cvss
        for c in f.cwes:
            if c not in cur.cwes:
                cur.cwes.append(c)
        for attr in ("fixed_version", "version", "location", "description", "package"):
            if not getattr(cur, attr) and getattr(f, attr):
                setattr(cur, attr, getattr(f, attr))
    return sorted(merged.values(), key=lambda x: (SEV_RANK[x.severity], -(x.cvss or 0), x.vuln_id, x.asset))
