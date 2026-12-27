"""Hand patch gaps to their owners as Jira or GitHub Issues.

By default PatchGap only writes the ticket files. Creating issues remotely happens
only when the operator explicitly passes --push.
"""

from __future__ import annotations

import csv
import io
import json
import os
import urllib.request
from pathlib import Path
from typing import Any

PRIORITY = {"P1": "Highest", "P2": "High", "P3": "Medium", "P4": "Low"}


def ticket_for(g: dict[str, Any]) -> dict[str, Any]:
    lines = [f"{g['title']}", "",
             f"Asset: {g['asset']} ({g['exposure']}, {g['criticality']})",
             f"Owner: {g['owner']}", f"Deadline: {g['deadline'][:10]}", f"Priority: {g['priority']['tier']}",
             f"Package: {g['package']} {g['version']}" + (f" -> {g['fixed_version']}" if g["fixed_version"] else ""),
             f"Reported by: {', '.join(g['scanners'])}", f"Patch blocker: {g['blocker']}",
             f"CISA KEV: {'yes' if g['intel']['kev'] else 'no'}"
             + (f" | EPSS: {g['intel']['epss']:.3f}" if g["intel"]["epss"] is not None else ""), "",
             "Detection coverage:"]
    lines += [f"- {r['title']} [{r['status']}]" for r in g["rules"]] or [f"- None. {g['coverage_reason']}"]
    lines += ["", "Suggested compensating controls:"] + [f"- {c['title']}: {c['detail']}" for c in g["controls"]]
    if g["hits"]:
        lines += ["", f"Warning: {len(g['hits'])} historical log events matched. Investigate possible earlier exploitation."]
    lines += ["", f"PatchGap ref: {g['id']}"]
    return {"gap": g["id"], "title": f"[PatchGap] {g['cve']} on {g['asset']}", "body": "\n".join(lines),
            "owner": g["owner"], "due": g["deadline"][:10], "priority": PRIORITY[g["priority"]["tier"]],
            "labels": ["patchgap", "security", g["priority"]["tier"]]}


def jira_csv(tickets: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Summary", "Issue Type", "Priority", "Due Date", "Assignee", "Description", "Labels", "Labels", "Labels"])
    for t in tickets:
        w.writerow([t["title"], "Task", t["priority"], t["due"], t["owner"], t["body"], *t["labels"]])
    return buf.getvalue()


def export_tickets(gaps: list[dict[str, Any]], system: str, dest: str | Path) -> Path:
    tickets = [ticket_for(g) for g in gaps if g["status"] != "closed"]
    d = Path(dest)
    d.mkdir(parents=True, exist_ok=True)
    if system == "jira":
        p = d / "jira-import.csv"
        with p.open("w", encoding="utf-8", newline="") as fh:
            fh.write(jira_csv(tickets))
    elif system == "github":
        p = d / "github-issues.json"
        p.write_text(json.dumps([{"title": t["title"], "body": t["body"], "labels": t["labels"]} for t in tickets], indent=2), encoding="utf-8")
    else:
        raise ValueError("system must be jira or github")
    return p


def push_github(gaps: list[dict[str, Any]], repo: str) -> list[str]:
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        raise RuntimeError("GITHUB_TOKEN is not set")
    base = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    urls = []
    for g in gaps:
        if g["status"] == "closed" or g.get("ticket"):
            continue
        t = ticket_for(g)
        req = urllib.request.Request(f"{base}/repos/{repo}/issues", method="POST",
                                     data=json.dumps({"title": t["title"], "body": t["body"], "labels": t["labels"]}).encode(),
                                     headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            url = json.load(r)["html_url"]
        g["ticket"] = url
        urls.append(url)
    return urls
