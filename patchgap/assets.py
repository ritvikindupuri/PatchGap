"""Asset inventory and risk prioritization."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .findings import Finding
from .platform_compat import read_text

EXPOSURE = {"internet": 1.0, "partner": 0.7, "internal": 0.4, "isolated": 0.15}
CRITICALITY = {"critical": 1.0, "high": 0.8, "medium": 0.55, "low": 0.3}


@dataclass
class Asset:
    id: str
    name: str = ""
    owner: str = "unassigned"
    exposure: str = "internal"
    criticality: str = "medium"
    environment: str = "production"
    platform: str = ""
    patch_blocker: str = ""
    image: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Asset":
        a = cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})
        a.name = a.name or a.id
        if a.exposure not in EXPOSURE:
            raise ValueError(f"Asset {a.id}: exposure must be one of {', '.join(EXPOSURE)}")
        if a.criticality not in CRITICALITY:
            raise ValueError(f"Asset {a.id}: criticality must be one of {', '.join(CRITICALITY)}")
        return a


def load_assets(path: str | Path) -> dict[str, Asset]:
    raw = json.loads(read_text(path))
    items = raw.get("assets", raw) if isinstance(raw, dict) else raw
    return {a.id: a for a in map(Asset.from_dict, items)}


def prioritize(f: Finding, asset: Asset, intel: dict[str, Any]) -> dict[str, Any]:
    """Score a finding 0-100 and decide whether it is serious enough to track."""
    cvss = f.cvss if f.cvss is not None else {"critical": 9.5, "high": 7.5, "medium": 5.0}.get(f.severity, 2.0)
    epss = intel.get("epss") or 0.0
    kev = bool(intel.get("kev"))
    exploit = 1.0 if kev else min(1.0, epss * 1.5)
    score = 100 * (0.30 * cvss / 10 + 0.35 * exploit + 0.20 * EXPOSURE[asset.exposure] + 0.15 * CRITICALITY[asset.criticality])
    exposed = asset.exposure == "internet"
    serious = bool(f.cve) and (
        kev
        or (f.severity == "critical" and (exposed or epss >= 0.1 or asset.criticality == "critical"))
        or (f.severity == "high" and epss >= 0.1 and asset.exposure in ("internet", "partner"))
    )
    if kev and exposed:
        tier, days = "P1", 3
    elif kev or (exposed and epss >= 0.5):
        tier, days = "P2", 7
    elif serious and (exposed or asset.criticality == "critical" or epss >= 0.5):
        tier, days = "P3", 14
    else:
        tier, days = "P4", 30
    reasons = []
    if kev:
        reasons.append("CISA KEV")
    if intel.get("ransomware"):
        reasons.append("ransomware use")
    if epss >= 0.1:
        reasons.append(f"EPSS {epss:.2f}")
    if exposed:
        reasons.append("internet-facing")
    if asset.criticality in ("critical", "high"):
        reasons.append(f"{asset.criticality} asset")
    blocker = asset.patch_blocker or ("No fixed version available" if not f.fixed_version else "")
    return {"score": round(score, 1), "tier": tier, "sla_days": days, "serious": serious,
            "reasons": reasons, "blocker": blocker}
