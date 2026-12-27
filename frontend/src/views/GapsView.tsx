import { useState } from "react";
import { ArrowLeft, ChevronDown, ChevronRight, ShieldAlert } from "lucide-react";
import { Page, type Ctx } from "../App";
import { day, scannerLabel, when } from "../api";
import { Badge, Button, Card, CopyButton, cx, Empty, KV, MetricStrip, Segmented } from "../components/ui";
import { GapCharts } from "../components/Charts";
import type { Control, Gap, Rule } from "../types";

const STATUS: Record<string, { label: string; tone: "ok" | "warn" | "bad" | "neutral" | "accent" }> = {
  covered: { label: "Covered", tone: "ok" },
  uncovered: { label: "No detection", tone: "warn" },
  open: { label: "Needs validation", tone: "accent" },
  closed: { label: "Closed", tone: "neutral" },
};
const COVERAGE: Record<string, string> = { "cve-specific": "CVE-specific", "class-generic": "Generic class", "llm-draft": "AI draft", none: "None" };

export function Status({ s }: { s: string }) {
  const m = STATUS[s] ?? { label: s, tone: "neutral" as const };
  return <Badge tone={m.tone} dot mono={false}>{m.label}</Badge>;
}
function Tier({ t }: { t: string }) {
  return <span className={cx("mono text-[12px] font-medium", t === "P1" ? "text-bad" : t === "P2" ? "text-[#c2410c]" : t === "P3" ? "text-[#a16207]" : "text-fg-2")}>{t}</span>;
}

export function GapsView({ ctx, gapId, setGapId }: { ctx: Ctx; gapId: string | null; setGapId: (id: string | null) => void }) {
  const { state, act, busy } = ctx;
  const [filter, setFilter] = useState<"active" | "uncovered" | "flagged" | "closed">("active");
  const gap = state.gaps.find((g) => g.id === gapId);
  if (gap) return <GapDetail ctx={ctx} g={gap} back={() => setGapId(null)} />;

  const s = state.summary;
  const rows = state.gaps.filter((g) =>
    filter === "closed" ? g.status === "closed" :
    g.status !== "closed" && (filter === "active" || (filter === "uncovered" ? g.status === "uncovered" : g.hits.length > 0)));

  const steps = [
    { n: 1, title: "Validate rules", text: `${s.rules_validated} of ${s.rules} rules passed testing`, key: "validate", label: "Validate",
      run: () => act<{ results: { passed: boolean }[] }>("validate", "/api/validate", {}, (r) => `${r.results.filter((x) => x.passed).length} of ${r.results.length} rules validated`) },
    { n: 2, title: "Check past logs", text: state.replay ? `${state.replay.hits} suspicious events in ${state.replay.events.toLocaleString()}` : "Not run yet", key: "replay", label: "Replay logs",
      run: () => act<{ hits: number }>("replay", "/api/replay", {}, (r) => `Replay finished: ${r.hits} suspicious events`) },
    { n: 3, title: "Confirm fixes", text: s.gaps_closed ? `${s.gaps_closed} gaps closed after rescan` : "Close gaps once a rescan is clean", key: "rescan", label: "Run rescan",
      run: () => act<{ closed: string[] }>("rescan", "/api/rescan", { sample: true }, (r) => r.closed.length ? `${r.closed.length} gaps closed and their rules retired` : "No new fixes found") },
  ];

  return (
    <Page title="Patch gaps" subtitle="Serious vulnerabilities waiting on a patch, and the temporary protection covering them."
      actions={<a href="/api/export" download onClick={() => setTimeout(ctx.refresh, 800)}
        className="inline-flex h-8 items-center rounded-md bg-accent px-3 text-[12.5px] font-medium text-white hover:bg-accent-strong">Export report</a>}>
      <MetricStrip items={[
        { label: "Open gaps", value: s.gaps_open, hint: `Across ${s.assets} assets` },
        { label: "Covered", value: s.covered, hint: "Validated detection in place" },
        { label: "No detection", value: s.uncovered, hint: "Rely on compensating controls" },
        { label: "Suspicious events", value: s.hits, hint: "Matched in past logs" },
      ]} />

      <GapCharts gaps={state.gaps} />

      <div className="grid grid-cols-3 gap-4">
        {steps.map((st) => (
          <div key={st.key} className="flex items-center justify-between gap-3 rounded-lg border border-line bg-surface px-4 py-3.5 shadow-[0_1px_2px_rgba(17,24,39,0.04)]">
            <div className="flex min-w-0 items-center gap-3">
              <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-accent-soft text-[11.5px] font-medium text-accent-strong num">{st.n}</span>
              <div className="min-w-0">
                <div className="font-medium">{st.title}</div>
                <div className="mt-0.5 text-[12px] text-muted">{st.text}</div>
              </div>
            </div>
            <Button onClick={st.run} disabled={!!busy || (st.key === "rescan" && state.dataset !== "sample")}>{busy === st.key ? "Working…" : st.label}</Button>
          </div>
        ))}
      </div>

      <Card flush title="Tracked vulnerabilities" actions={
        <Segmented value={filter} onChange={setFilter} options={[
          { value: "active", label: "All open" }, { value: "uncovered", label: "No detection" },
          { value: "flagged", label: "Flagged" }, { value: "closed", label: `Closed (${s.gaps_closed})` }]} />}>
        {rows.length === 0 ? <Empty title="Nothing here" hint="No patch gaps match this filter." /> : (
          <table className="w-full text-left [&_td]:pr-5 [&_th]:pr-5">
            <thead className="text-[11.5px] text-muted">
              <tr className="border-b border-line">
                <th className="py-2.5 pl-5 font-medium">Vulnerability</th>
                <th className="font-medium">Asset</th>
                <th className="font-medium">Priority</th>
                <th className="font-medium">Owner</th>
                <th className="font-medium">Due</th>
                <th className="font-medium">Status</th>
                <th className="w-10" />
              </tr>
            </thead>
            <tbody>
              {rows.map((g) => (
                <tr key={g.id} data-cve={g.cve} onClick={() => setGapId(g.id)} className="cursor-pointer border-b border-line last:border-0 hover:bg-elevated/60">
                  <td className="max-w-[380px] py-3.5 pr-6 pl-5">
                    <div className="flex items-center gap-2">
                      <span className="mono text-[12.5px] text-fg">{g.cve}</span>
                      {g.intel.kev && <Badge tone="bad">KEV</Badge>}
                      {g.hits.length > 0 && <Badge tone="warn" mono={false}>{g.hits.length} flagged</Badge>}
                    </div>
                    <div className="mt-1 truncate text-[12.5px] text-muted">{g.title}</div>
                  </td>
                  <td className="text-fg-2">{g.asset}</td>
                  <td><Tier t={g.priority.tier} /></td>
                  <td className="text-fg-2">{g.owner}</td>
                  <td className="text-fg-2 num">{day(g.deadline)}</td>
                  <td><Status s={g.status} /></td>
                  <td className="pr-4 text-faint"><ChevronRight size={15} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </Page>
  );
}

function GapDetail({ ctx, g, back }: { ctx: Ctx; g: Gap; back: () => void }) {
  const [tab, setTab] = useState<"rules" | "controls" | "history">("rules");
  return (
    <Page title={<span className="flex items-center gap-3"><span className="mono">{g.cve}</span><Status s={g.status} /></span>}
      subtitle={g.title}
      actions={<Button variant="ghost" onClick={back}><ArrowLeft size={14} /> All gaps</Button>}>
      <div className="grid grid-cols-[1fr_320px] items-start gap-6">
        <div className="min-w-0 space-y-4">
          <Segmented value={tab} onChange={setTab} options={[
            { value: "rules", label: `Detection rules (${g.rules.length})` },
            { value: "controls", label: `Controls (${g.controls.length})` },
            { value: "history", label: `Past activity (${g.hits.length})` }]} />
          {tab === "rules" && (g.rules.length ? g.rules.map((r) => <RuleCard key={r.id} r={r} />) : (
            <Card><div className="flex gap-3"><ShieldAlert size={18} className="mt-0.5 shrink-0 text-warn" />
              <div><div className="font-medium">No reliable detection for this CVE</div>
                <p className="mt-1 text-muted">{g.coverage_reason}</p>
                <p className="mt-2 text-muted">Use the suggested controls until the patch lands.</p></div></div></Card>))}
          {tab === "rules" && g.rules.length > 0 && g.coverage_reason && <p className="text-[12.5px] text-muted">{g.coverage_reason}</p>}
          {tab === "controls" && <Card flush>{g.controls.map((c) => <ControlRow key={c.id} ctx={ctx} g={g} c={c} />)}</Card>}
          {tab === "history" && (
            <Card flush>
              {g.hits.length === 0 ? <Empty title="No suspicious activity found" hint="Validated rules matched nothing in the replayed logs." /> :
                g.hits.map((h, i) => <HitRow key={i} h={h} />)}
            </Card>)}
        </div>
        <Card title="Details">
          <KV k="Priority" v={<><Tier t={g.priority.tier} /> <span className="text-muted">· score {g.priority.score}</span></>} mono={false} />
          <KV k="Owner" v={g.owner} mono={false} />
          <KV k="Due" v={day(g.deadline)} mono={false} />
          <KV k="Asset" v={`${g.asset} · ${g.exposure}`} mono={false} />
          <KV k="Package" v={`${g.package.split(":").pop()} ${g.version}`} />
          <KV k="Fixed in" v={g.fixed_version || "No fix available"} />
          <KV k="EPSS" v={g.intel.epss == null ? "—" : g.intel.epss.toFixed(3)} />
          <KV k="Coverage" v={COVERAGE[g.coverage] ?? g.coverage} mono={false} />
          <KV k="Reported by" v={<span className="flex flex-wrap gap-1">{g.scanners.map((s) => <Badge key={s} mono={false}>{scannerLabel(s)}</Badge>)}</span>} mono={false} />
          <div className="mt-3 border-t border-line pt-3">
            <div className="text-[12px] text-muted">Why it isn't patched</div>
            <div className="mt-1 text-[12.5px] text-fg-2">{g.blocker}</div>
          </div>
        </Card>
      </div>
    </Page>
  );
}

const FORMATS = [{ value: "sigma", label: "Sigma" }, { value: "kql", label: "Sentinel KQL" }, { value: "spl", label: "Splunk SPL" }, { value: "falco", label: "Falco" }];

function RuleCard({ r }: { r: Rule }) {
  const opts = FORMATS.filter((f) => r.formats[f.value]);
  const [fmt, setFmt] = useState("sigma");
  const v = r.validation;
  return (
    <Card flush>
      <div className="flex items-start justify-between gap-4 px-5 py-4">
        <div>
          <div className="font-medium">{r.title}</div>
          <div className="mt-1 text-[12.5px] text-muted">
            {v ? <>Caught {v.detected} of {v.attacks} attack-like events · {v.false_positives} false positives in {v.benign} benign events</> : "Not tested yet"}
            {" · "}{r.confidence} confidence
          </div>
        </div>
        <Badge tone={r.status === "validated" ? "ok" : r.status === "failed" ? "bad" : "neutral"} dot mono={false}>{r.status}</Badge>
      </div>
      <div className="flex items-center justify-between border-t border-line px-5 py-2.5">
        <Segmented value={fmt} onChange={setFmt} options={opts} />
        <CopyButton text={r.formats[fmt]} />
      </div>
      <pre className="mono max-h-[340px] overflow-auto border-t border-line bg-canvas px-5 py-4 text-[12px] leading-relaxed whitespace-pre-wrap break-words text-fg-2">{r.formats[fmt]}</pre>
    </Card>
  );
}

const KIND: Record<string, string> = { waf: "WAF", network: "Network", admission: "Kubernetes", config: "Config" };

function ControlRow({ ctx, g, c }: { ctx: Ctx; g: Gap; c: Control }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="border-b border-line last:border-0">
      <div className="flex items-center gap-4 px-5 py-4">
        <button className="flex min-w-0 flex-1 items-start gap-3 text-left" onClick={() => setOpen(!open)}>
          {open ? <ChevronDown size={15} className="mt-0.5 shrink-0 text-muted" /> : <ChevronRight size={15} className="mt-0.5 shrink-0 text-muted" />}
          <div className="min-w-0">
            <div className="flex items-center gap-2"><span className="font-medium">{c.title}</span><Badge mono={false}>{KIND[c.kind] ?? c.kind}</Badge></div>
            <div className="mt-1 text-[12.5px] text-muted">{c.detail}</div>
          </div>
        </button>
        {c.status === "proposed" ? (
          <Button onClick={() => ctx.act("control", "/api/control", { gap: g.id, control: c.id, status: "accepted" }, () => "Control marked as accepted")}>Accept</Button>
        ) : <Badge tone={c.status === "accepted" ? "ok" : "neutral"} mono={false}>{c.status}</Badge>}
      </div>
      {open && <pre className="mono overflow-auto border-t border-line bg-canvas px-5 py-4 text-[12px] leading-relaxed whitespace-pre-wrap break-words text-fg-2">{c.manifest}</pre>}
    </div>
  );
}

function HitRow({ h }: { h: Gap["hits"][number] }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="border-b border-line last:border-0">
      <button className="flex w-full items-center gap-4 px-5 py-3.5 text-left hover:bg-elevated/60" onClick={() => setOpen(!open)}>
        <span className="w-32 shrink-0 text-fg-2 num">{when(h.time)}</span>
        <span className="mono w-32 shrink-0 text-[12px]">{h.source_ip || "—"}</span>
        <span className="min-w-0 flex-1 truncate text-muted">{h.title}</span>
        <ChevronRight size={14} className={cx("text-faint transition-transform", open && "rotate-90")} />
      </button>
      {open && <pre className="mono overflow-auto border-t border-line bg-canvas px-5 py-4 text-[12px] text-fg-2">{JSON.stringify(h.event, null, 2)}</pre>}
    </div>
  );
}
