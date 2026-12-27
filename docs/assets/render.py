"""Render the PatchGap architecture diagram."""

import base64
import os
import struct

import cairosvg

HERE = os.path.dirname(os.path.abspath(__file__))
FONT = "DejaVu Sans"
INK = "#232F3E"
SUB = "#5F6B7A"
LINE = "#545B64"
BADGE = "#007CBD"

TOP = 270
W, H = 2580, 1300 + TOP
CW, CH = 290, 160
ICON = 56

def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


SHIELD = "M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"
# Lucide outline icons (24x24 viewBox), drawn plainly with no tile behind them.
GLYPH = {
    "agent": '<path d="M12 8V4H8"/><rect width="16" height="12" x="4" y="8" rx="2"/><path d="M2 14h2"/><path d="M20 14h2"/><path d="M15 13v2"/><path d="M9 13v2"/>',
    "console": '<rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" x2="16" y1="21" y2="21"/><line x1="12" x2="12" y1="17" y2="21"/>',
    "policy": f'<path d="{SHIELD}"/><path d="m9 12 2 2 4-4"/>',
    "browser": '<rect x="2" y="4" width="20" height="16" rx="2"/><path d="M14 4v4"/><path d="M18 4v4"/><path d="M2 8h20"/>',
    "sanitizer": '<path d="M10 20a1 1 0 0 0 .553.895l2 1A1 1 0 0 0 14 21v-7a2 2 0 0 1 .517-1.341L21.74 4.67A1 1 0 0 0 21 3H3a1 1 0 0 0-.742 1.67l7.225 7.989A2 2 0 0 1 10 14z"/>',
    "egress": f'<path d="{SHIELD}"/><path d="m4.243 5.21 14.39 12.472"/>',
    "audit": '<path d="m11 6 1.5-1.5a5 5 0 0 1 8.415 3.51A5 5 0 0 1 19.5 11.5L18 13"/><path d="m13 18-1.5 1.5a5 5 0 0 1-8.415-3.51A5 5 0 0 1 4.5 12.5L6 11"/><path d="m9 15 6-6"/>',
    "web": '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>',
    "lock": f'<path d="{SHIELD}"/>',
}
ICON_INK = "#232F3E"


def icon(glyph, x, y, size, color=ICON_INK):
    return (f'<g transform="translate({x} {y}) scale({size / 24})" fill="none" stroke="{color}" stroke-width="1.8" '
            f'stroke-linecap="round" stroke-linejoin="round">{GLYPH[glyph]}</g>')


def card(x, y, glyph, color, title, sub):
    cx = x + CW / 2
    return (f'<rect x="{x}" y="{y}" width="{CW}" height="{CH}" rx="8" fill="#FFFFFF" stroke="{color}" stroke-width="1.6"/>'
            + icon(glyph, cx - ICON / 2, y + 16, ICON, color)
            + f'<text x="{cx}" y="{y + 108}" text-anchor="middle" font-family="{FONT}" font-size="19" '
            f'font-weight="bold" fill="{INK}">{esc(title)}</text>'
            f'<text x="{cx}" y="{y + 134}" text-anchor="middle" font-family="{FONT}" font-size="15" '
            f'fill="{SUB}">{esc(sub)}</text>')


LOGOS = os.path.join(HERE, "logos")


def logo(name, cx, cy, mw, mh):
    """Place an official logo centered at (cx, cy), fitted inside mw x mh."""
    with open(os.path.join(LOGOS, name + ".png"), "rb") as f:
        raw = f.read()
    iw, ih = struct.unpack(">II", raw[16:24])
    k = min(mw / iw, mh / ih)
    w, h = iw * k, ih * k
    data = base64.b64encode(raw).decode()
    return (f'<image x="{cx - w / 2:.1f}" y="{cy - h / 2:.1f}" width="{w:.1f}" height="{h:.1f}" '
            f'xlink:href="data:image/png;base64,{data}"/>')


MARK = 48
CELL = 88


def logo_row(cx, cy, items):
    """Uniform icon-style marks in equal cells, each with a small label underneath."""
    x = cx - CELL * (len(items) - 1) / 2
    out = []
    for name, caption in items:
        out.append(logo(name, x, cy, MARK, MARK))
        if caption:
            out.append(f'<text x="{x:.1f}" y="{cy + MARK / 2 + 18:.1f}" text-anchor="middle" font-family="{FONT}" '
                   f'font-size="12.5" fill="{SUB}">{esc(caption)}</text>')
        x += CELL
    return "".join(out)


def logo_card(x, y, h, color, title, sub, rows):
    cx = x + CW / 2
    out = f'<rect x="{x}" y="{y}" width="{CW}" height="{h}" rx="8" fill="#FFFFFF" stroke="{color}" stroke-width="1.6"/>'
    for ry, items in rows:
        out += logo_row(cx, y + ry, items)
    out += (f'<text x="{cx}" y="{y + h - 52}" text-anchor="middle" font-family="{FONT}" font-size="19" '
            f'font-weight="bold" fill="{INK}">{esc(title)}</text>'
            f'<text x="{cx}" y="{y + h - 26}" text-anchor="middle" font-family="{FONT}" font-size="15" '
            f'fill="{SUB}">{esc(sub)}</text>')
    return out


def path_d(pts, r=8):
    d = f"M{pts[0][0]} {pts[0][1]}"
    for i in range(1, len(pts) - 1):
        (x0, y0), (x1, y1), (x2, y2) = pts[i - 1], pts[i], pts[i + 1]

        def toward(ax, ay, bx, by):
            L = abs(bx - ax) + abs(by - ay)
            k = min(r, L / 2) / L if L else 0
            return ax + (bx - ax) * k, ay + (by - ay) * k
        ax, ay = toward(x1, y1, x0, y0)
        bx, by = toward(x1, y1, x2, y2)
        d += f" L{ax} {ay} Q{x1} {y1} {bx} {by}"
    d += f" L{pts[-1][0]} {pts[-1][1]}"
    return d


def arrow(pts, dashed=False, both=False):
    dash = ' stroke-dasharray="7 5"' if dashed else ""
    start = ' marker-start="url(#arrs)"' if both else ""
    return (f'<path d="{path_d(pts)}" fill="none" stroke="{LINE}" stroke-width="1.8"{dash} '
            f'stroke-linejoin="round" marker-end="url(#arr)"{start}/>')


def label(cx, cy, text):
    w = len(text) * 7.6 + 16
    return (f'<rect x="{cx - w / 2}" y="{cy - 13}" width="{w}" height="26" rx="3" fill="#FFFFFF"/>'
            f'<text x="{cx}" y="{cy + 5}" text-anchor="middle" font-family="{FONT}" font-size="14.5" fill="#3B4552">{esc(text)}</text>')


def badge(cx, cy, n):
    return (f'<rect x="{cx - 15}" y="{cy - 15}" width="30" height="30" rx="3" fill="{BADGE}"/>'
            f'<text x="{cx}" y="{cy + 6}" text-anchor="middle" font-family="{FONT}" font-size="17" '
            f'font-weight="bold" fill="#FFFFFF">{n}</text>')


def boundary(x, y, w, h, fill, stroke, dashed=False, sw=2, opacity=1.0):
    dash = ' stroke-dasharray="8 5"' if dashed else ""
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="2" fill="{fill}" fill-opacity="{opacity}" '
            f'stroke="{stroke}" stroke-width="{sw}"{dash}/>')


def text(x, y, s, size=16, bold=False, fill=INK, anchor="start"):
    fw = ' font-weight="bold"' if bold else ""
    return (f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-family="{FONT}" font-size="{size}"{fw} '
            f'fill="{fill}">{esc(s)}</text>')



GLYPH.update({
    "scan": '<path d="M3 7V5a2 2 0 0 1 2-2h2"/><path d="M17 3h2a2 2 0 0 1 2 2v2"/><path d="M21 17v2a2 2 0 0 1-2 2h-2"/><path d="M7 21H5a2 2 0 0 1-2-2v-2"/><circle cx="12" cy="12" r="3"/><path d="m16 16-1.9-1.9"/>',
    "intel": '<path d="M4.9 19.1C1 15.2 1 8.8 4.9 4.9"/><path d="M7.8 16.2c-2.3-2.3-2.3-6.1 0-8.5"/><circle cx="12" cy="12" r="2"/><path d="M16.2 7.8c2.3 2.3 2.3 6.1 0 8.5"/><path d="M19.1 4.9C23 8.8 23 15.1 19.1 19"/>',
    "merge": '<circle cx="18" cy="18" r="3"/><circle cx="6" cy="6" r="3"/><path d="M6 21V9a9 9 0 0 0 9 9"/>',
    "track": '<rect width="8" height="4" x="8" y="2" rx="1" ry="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/><path d="m9 14 2 2 4-4"/>',
    "rule": '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="m10 13-2 2 2 2"/><path d="m14 17 2-2-2-2"/>',
    "flask": '<path d="M14 2v6a2 2 0 0 0 .245.96l5.51 10.08A2 2 0 0 1 18 22H6a2 2 0 0 1-1.755-2.96l5.51-10.08A2 2 0 0 0 10 8V2"/><path d="M6.453 15h11.094"/><path d="M8.5 2h7"/>',
    "replay": '<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l4 2"/>',
    "logs": '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5V19A9 3 0 0 0 21 19V5"/><path d="M3 12A9 3 0 0 0 21 12"/>',
    "siem": '<path d="M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2"/>',
})

p = [f'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
     '<defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
     f'<path d="M0 0L10 5L0 10z" fill="{LINE}"/></marker>'
     '<marker id="arrs" viewBox="0 0 10 10" refX="1" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
     f'<path d="M10 0L0 5L10 10z" fill="{LINE}"/></marker></defs>',
     f'<rect width="{W}" height="{H}" fill="#FFFFFF"/>', f'<g transform="translate(0 {TOP})">']

TY, BY = 250, 680
X0, X1, X2, X3, X4 = 50, 600, 1110, 1620, 2240
GX, GY, GW, GH = 560, 90 - TOP, 1410, 840 + TOP
MY = -120
p.append(boundary(GX, GY, GW, GH, "#F7F8FA", "#232F3E"))
with open(os.path.join(HERE, "logo.png"), "rb") as f:
    _mark = base64.b64encode(f.read()).decode()
p.append(f'<image x="{GX + 14}" y="{GY + 6}" width="32" height="32" xlink:href="data:image/png;base64,{_mark}"/>')
p.append(text(GX + 54, GY + 30, "PatchGap", 20, True))
p.append(text(GX + 180, GY + 30, "trust boundary: nothing is deployed automatically", 15, False, SUB))

LX, LY = X3 - 30, 172
p.append(boundary(LX, LY, CW + 60, BY + CH + 30 - LY, "#1A9C37", "#1A9C37", dashed=True, opacity=0.05))
p.append(text(LX + 16, LY + 28, "Detection Lab", 16, True, "#157A2B"))
p.append(text(LX + 16, LY + 50, "only passing rules leave", 14, False, "#157A2B"))

p.append(boundary(24, 172, CW + 52, 900 - 172, "#F5F5F5", "#666666", sw=1.6))
p.append(text(40, 202, "External Sources", 16, True, "#444E5A"))

p.append(boundary(X4 - 26, MY - 60, CW + 52, 900 - (MY - 60), "#F5F5F5", "#666666", sw=1.6))
p.append(text(X4 - 10, MY - 30, "Security Team", 16, True, "#444E5A"))

UX, UY = X2 - 30, 1010
p.append(boundary(UX, UY, CW + 60, 250, "#FDECEE", "#DD344C", dashed=True, opacity=0.55))
p.append(text(UX + 14, UY + 28, "Untrusted Logs", 16, True, "#B02A3C"))
LOGY = UY + 56

yt, yb = TY + CH / 2, BY + CH / 2
c = lambda x: x + CW / 2
labels, badges = [], []

def h(x1, x2, y, lab, n=None, mid=None):
    p.append(arrow([(x1, y), (x2, y)]))
    m = mid if mid is not None else (x1 + x2) / 2
    labels.append(label(m, y, lab))
    if n: badges.append(badge(m, y + 42, n))

def v(x, y1, y2, lab, n=None, mid=None):
    p.append(arrow([(x, y1), (x, y2)]))
    m = mid if mid is not None else (y1 + y2) / 2
    labels.append(label(x, m, lab))
    if n: badges.append(badge(x, m + 42, n))

h(X0 + CW, X1, yt, "scanner findings", 1, 463)
p.append(arrow([(X0 + CW, yb), (463, yb), (463, 500), (X1 + 60, 500), (X1 + 60, TY + CH)]))
labels.append(label(463, 600, "KEV + EPSS scores"))
badges.append(badge(463, 642, 2))
h(X1 + CW, X2, yt, "enriched findings", 3)
h(X2 + CW, X3, yt, "open patch gaps", 4, 1495)
v(c(X3), TY + CH, BY, "drafted rules", 5)
h(X3, X2 + CW, yb, "validated rules", 6, 1495)
v(c(X2) + 70, LOGY, BY + CH, "historical events", None, 970)
h(X3 + CW, X4, yb, "exported rule files", 7, 2092)
v(c(X2), TY + CH, BY, "tracked gaps", None)
h(X2, X1 + CW, yb, "flagged events")
v(c(X1) + 70, TY + CH, BY, "ingest records", None, 600)
p.append(arrow([(c(X2) + 80, TY), (c(X2) + 80, 110), (c(X4), 110), (c(X4), TY)], both=True))
labels.append(label(1800, 110, "analyst questions + advice"))
p.append(arrow([(c(X2) - 60, TY), (c(X2) - 60, MY + CH / 2), (X3, MY + CH / 2)], both=True))
labels.append(label(1405, MY + CH / 2, "workspace state"))
p.append(arrow([(X3 + CW, MY + CH / 2), (X4, MY + CH / 2)], both=True))
labels.append(label(2092, MY + CH / 2, "MCP tool calls"))

p.append(logo_card(X0, TY - 20, 300, "#232F3E", "Security Scanners", "Vulnerability, secret and IaC scans", [
    (46, [("snyk", "Snyk"), ("trivy", "Trivy"), ("grype", "Grype")]),
    (146, [("osv", "OSV-Scanner"), ("gitleaks", "Gitleaks"), ("checkov", "Checkov")]),
]))
p.append(logo_card(X0, BY - 20, 200, "#DD344C", "Threat Intelligence", "CISA KEV and EPSS feeds", [
    (52, [("cisa", "CISA KEV"), ("epss", "EPSS")]),
]))
p.append(card(X1, TY, "merge", "#ED7100", "Finding Merger", "Deduplicates and enriches findings"))
p.append(card(X2, TY, "track", "#8C4FFF", "Gap Tracker", "Owns deadlines and rescans"))
p.append(logo_card(X3, TY, CH, "#1A9C37", "Rule Builder", "Drafts Sigma rules and controls", [(44, [("sigma", "")])]))
p.append(card(X3, BY, "flask", "#1A9C37", "Rule Validator", "Tests attack and benign events"))
p.append(card(X2, BY, "replay", "#DD344C", "Log Replay", "Flags earlier exploitation"))
p.append(card(X1, BY, "audit", "#7C3AED", "Audit Trail", "Hash-chained record of changes"))
p.append(logo_card(X4, TY, 190, "#E7157B", "Analyst Workspace", "CLI, dashboard and AI assistant", [(48, [("gemini", "Gemini")])]))
p.append(logo_card(X4, BY - 110, 300, "#007CBD", "SIEM and Ticketing", "Detection and ticket handoff", [
    (46, [("sentinel", "Sentinel"), ("splunk", "Splunk"), ("falco", "Falco")]),
    (146, [("jira", "Jira"), ("github", "GitHub")]),
]))
p.append(card(X2, LOGY, "logs", "#687078", "Historical Logs", "Past web and host events"))
p.append(logo_card(X3, MY, CH, "#232F3E", "MCP Server", "Exposes findings over local stdio", [(44, [("mcp", "")])]))
p.append(card(X4, MY, "agent", "#E7157B", "MCP Client", "External AI assistant or editor"))

p.extend(labels)
p.extend(badges)
p.append("</g></svg>")
svg = "".join(p)
with open(os.path.join(HERE, "architecture.svg"), "w", encoding="utf-8") as f:
    f.write(svg)
cairosvg.svg2png(bytestring=svg.encode(), write_to=os.path.join(HERE, "architecture.png"), output_width=W, output_height=H)
print("wrote", W, H)
