import type { ReactNode } from "react";
import { day, scannerLabel } from "../api";
import type { Finding, Gap } from "../types";

const C = {
  brand: "#3557e8",
  brandSoft: "#a5b8ff",
  teal: "#0d9488",
  tealSoft: "#5eead4",
  amber: "#f59e0b",
  red: "#dc2626",
  orange: "#ea580c",
  yellow: "#eab308",
  slate: "#94a3b8",
};

export const SEVERITY: { key: string; label: string; color: string }[] = [
  { key: "critical", label: "Critical", color: C.red },
  { key: "high", label: "High", color: C.orange },
  { key: "medium", label: "Medium", color: C.yellow },
  { key: "low", label: "Low", color: C.brandSoft },
];
const TIER: Record<string, string> = { P1: C.red, P2: C.orange, P3: C.yellow, P4: C.brandSoft };

function Panel({ title, note, children }: { title: string; note?: string; children: ReactNode }) {
  return (
    <section className="flex min-w-0 flex-col rounded-lg border border-line bg-surface p-5 shadow-[0_1px_2px_rgba(17,24,39,0.04)]">
      <header className="mb-4 flex items-baseline justify-between gap-3">
        <h2 className="text-[13px] font-semibold text-fg">{title}</h2>
        {note && <span className="truncate text-[11.5px] text-muted">{note}</span>}
      </header>
      <div className="flex-1">{children}</div>
    </section>
  );
}

function None() {
  return <div className="flex h-full min-h-24 items-center justify-center text-[12.5px] text-muted">No data yet</div>;
}

type Slice = { label: string; value: number; color: string };

function Donut({ slices, center, caption }: { slices: Slice[]; center: string; caption: string }) {
  const total = slices.reduce((a, s) => a + s.value, 0);
  const r = 42, len = 2 * Math.PI * r;
  const shown = slices.filter((s) => s.value);
  const starts = shown.map((_, i) => shown.slice(0, i).reduce((a, s) => a + s.value, 0));
  return (
    <div className="flex items-center gap-5">
      <svg viewBox="0 0 110 110" className="h-[118px] w-[118px] shrink-0" role="img" aria-label={slices.map((s) => `${s.label} ${s.value}`).join(", ")}>
        <circle cx="55" cy="55" r={r} fill="none" stroke="#eef0f5" strokeWidth="13" />
        {shown.map((s, i) => {
          const part = (s.value / total) * len;
          const off = (starts[i] / total) * len;
          return <circle key={s.label} cx="55" cy="55" r={r} fill="none" stroke={s.color} strokeWidth="13"
            strokeDasharray={`${Math.max(part - (part < len ? 1.5 : 0), 0.1)} ${len}`} strokeDashoffset={-off} transform="rotate(-90 55 55)"><title>{`${s.label}: ${s.value}`}</title></circle>;
        })}
        <text x="55" y="56" textAnchor="middle" className="fill-fg text-[20px] font-semibold">{center}</text>
        <text x="55" y="71" textAnchor="middle" className="fill-muted text-[9.5px]">{caption}</text>
      </svg>
      <ul className="min-w-0 flex-1 space-y-2">
        {slices.map((s) => (
          <li key={s.label} className="flex items-center gap-2 text-[12.5px]">
            <span className="h-2.5 w-2.5 shrink-0 rounded-sm" style={{ background: s.color }} />
            <span className="truncate text-fg-2">{s.label}</span>
            <span className="ml-auto font-medium text-fg num">{s.value}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Bars({ rows, onPick, active, labelWidth = 92 }: { rows: (Slice & { key?: string })[]; onPick?: (k: string) => void; active?: string; labelWidth?: number }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <div className="space-y-2">
      {rows.map((r) => {
        const body = <>
          <span className="shrink-0 truncate text-left text-fg-2" style={{ width: labelWidth }}>{r.label}</span>
          <span className="h-2.5 flex-1 overflow-hidden rounded-full bg-elevated">
            <span className="block h-full rounded-full" style={{ width: `${(r.value / max) * 100}%`, background: r.color }} />
          </span>
          <span className="w-7 shrink-0 text-right font-medium text-fg num">{r.value}</span>
        </>;
        return onPick && r.key ? (
          <button key={r.label} onClick={() => onPick(r.key!)} aria-pressed={active === r.key}
            className={`flex w-full items-center gap-3 rounded px-1 py-0.5 text-[12.5px] hover:bg-elevated ${active === r.key ? "bg-accent-soft" : ""}`}>{body}</button>
        ) : <div key={r.label} className="flex items-center gap-3 px-1 py-0.5 text-[12.5px]">{body}</div>;
      })}
    </div>
  );
}

export function GapCharts({ gaps }: { gaps: Gap[] }) {
  const open = gaps.filter((g) => g.status !== "closed");
  const count = (s: string) => open.filter((g) => g.status === s).length;
  const covered = count("covered");
  const cov: Slice[] = [
    { label: "Covered", value: covered, color: C.teal },
    { label: "No detection", value: count("uncovered"), color: C.amber },
    ...(count("open") ? [{ label: "Needs validation", value: count("open"), color: C.brand }] : []),
  ];
  const tiers = [...new Set(open.map((g) => g.priority.tier))].sort().map((t) => ({
    label: t, value: open.filter((g) => g.priority.tier === t).length, color: TIER[t] ?? C.slate,
  }));
  const byDay = new Map<string, { covered: number; other: number }>();
  for (const g of open) {
    const k = g.deadline.slice(0, 10);
    const e = byDay.get(k) ?? { covered: 0, other: 0 };
    if (g.status === "covered") e.covered++; else e.other++;
    byDay.set(k, e);
  }
  const days = [...byDay.entries()].sort(([a], [b]) => a.localeCompare(b)).slice(0, 8);
  const peak = Math.max(1, ...days.map(([, e]) => e.covered + e.other));

  return (
    <div className="grid grid-cols-3 gap-4" data-testid="gap-charts">
      <Panel title="Detection coverage" note="Open gaps">
        {open.length ? <Donut slices={cov} center={`${Math.round((covered / open.length) * 100)}%`} caption="covered" /> : <None />}
      </Panel>
      <Panel title="Gaps by priority" note="P1 is most urgent">
        {tiers.length ? <div className="flex h-full items-center"><div className="w-full"><Bars rows={tiers} labelWidth={28} /></div></div> : <None />}
      </Panel>
      <Panel title="Upcoming deadlines" note="Open gaps due">
        {days.length ? (
          <div className="flex h-[118px] items-end gap-2 border-b border-line">
            {days.map(([k, e]) => {
              const n = e.covered + e.other;
              return (
                <div key={k} className="flex h-full min-w-0 flex-1 flex-col items-center justify-end" title={`${day(k)}: ${n} due, ${e.covered} covered`}>
                  <span className="mb-1 text-[11.5px] font-medium text-fg num">{n}</span>
                  <div className="flex w-full max-w-10 flex-col overflow-hidden rounded-t" style={{ height: `${(n / peak) * 80}%` }}>
                    {e.other > 0 && <div style={{ flex: e.other, background: C.amber }} />}
                    {e.covered > 0 && <div style={{ flex: e.covered, background: C.teal }} />}
                  </div>
                </div>
              );
            })}
          </div>
        ) : <None />}
        {days.length > 0 && (
          <div className="mt-1.5 flex gap-2">
            {days.map(([k]) => <span key={k} className="min-w-0 flex-1 truncate text-center text-[11px] text-muted num">{day(k)}</span>)}
          </div>
        )}
      </Panel>
    </div>
  );
}

export function FindingCharts({ findings, scanners, scanner, onScanner }: {
  findings: Finding[]; scanners: Record<string, number>; scanner: string; onScanner: (s: string) => void;
}) {
  const sev = SEVERITY.map((s) => ({ label: s.label, color: s.color, value: findings.filter((f) => f.severity === s.key).length }));
  const known = sev.reduce((a, s) => a + s.value, 0);
  if (findings.length > known) sev.push({ label: "Other", color: C.slate, value: findings.length - known });
  const src = Object.entries(scanners).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ key: k, label: scannerLabel(k), value: v, color: C.brand }));
  return (
    <div className="grid grid-cols-2 gap-4">
      <Panel title="Findings by severity" note={`${findings.length} unique`}>
        {findings.length ? <div className="flex h-full items-center"><div className="w-full max-w-[360px]"><Donut slices={sev} center={String(findings.length)} caption="findings" /></div></div> : <None />}
      </Panel>
      <Panel title="Findings by scanner" note="Click to filter">
        {src.length ? <Bars rows={src} active={scanner} onPick={(k) => onScanner(k === scanner ? "" : k)} /> : <None />}
      </Panel>
    </div>
  );
}
