"""CISA KEV and FIRST EPSS enrichment with a bundled offline snapshot."""

from __future__ import annotations

import csv
import gzip
import io
import json
import urllib.request
from pathlib import Path
from typing import Any

DATA = Path(__file__).resolve().parent / "data"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


def _get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "PatchGap/1.0"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


class Intel:
    def __init__(self, snapshot: dict[str, Any], source: str = "bundled-snapshot") -> None:
        self.kev: dict[str, dict[str, Any]] = snapshot["kev"]
        self.epss: dict[str, list[float]] = snapshot["epss"]
        self.meta = {k: snapshot.get(k) for k in ("kev_version", "kev_released", "epss_date", "epss_scope")}
        self.meta["source"] = source

    @classmethod
    def load(cls, override: Path | None = None) -> "Intel":
        if override and override.exists():
            with gzip.open(override, "rt", encoding="utf-8") as f:
                return cls(json.load(f), "refreshed-cache")
        with gzip.open(DATA / "intel.json.gz", "rt", encoding="utf-8") as f:
            return cls(json.load(f))

    def lookup(self, cve: str) -> dict[str, Any]:
        k = self.kev.get(cve)
        e = self.epss.get(cve)
        return {
            "kev": bool(k),
            "kev_added": k["added"] if k else "",
            "kev_name": k["name"] if k else "",
            "ransomware": bool(k and k.get("ransomware")),
            "kev_cwes": list(k.get("cwes", [])) if k else [],
            "epss": e[0] if e else None,
            "epss_percentile": e[1] if e else None,
        }

    @staticmethod
    def refresh(dest: Path) -> "Intel":
        k = json.loads(_get(KEV_URL))
        kev = {v["cveID"]: {"vendor": v["vendorProject"], "product": v["product"], "name": v["vulnerabilityName"],
                            "added": v["dateAdded"], "due": v["dueDate"],
                            "ransomware": v.get("knownRansomwareCampaignUse") == "Known", "cwes": v.get("cwes", [])}
               for v in k["vulnerabilities"]}
        text = gzip.decompress(_get(EPSS_URL)).decode()
        header, body = text.split("\n", 1)
        epss = {r["cve"]: [float(r["epss"]), float(r["percentile"])] for r in csv.DictReader(io.StringIO(body))}
        snap = {"kev_version": k["catalogVersion"], "kev_released": k["dateReleased"],
                "epss_date": header.split("score_date:")[-1].strip(), "epss_scope": "Full EPSS feed",
                "kev": kev, "epss": epss}
        dest.parent.mkdir(parents=True, exist_ok=True)
        with gzip.open(dest, "wt", encoding="utf-8") as f:
            json.dump(snap, f, separators=(",", ":"))
        return Intel(snap, "refreshed-cache")
