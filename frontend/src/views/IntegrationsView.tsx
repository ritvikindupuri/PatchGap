import { useRef, useState } from "react";
import { Page, type Ctx } from "../App";
import { when } from "../api";
import { Badge, Button, Card, Segmented } from "../components/ui";
import type { Bench } from "../types";

const OUTPUTS = [
  ["Sigma", "Portable detection rules"], ["Microsoft Sentinel", "KQL queries"], ["Splunk", "SPL searches"],
  ["Falco", "Runtime rules for process and network events"], ["Jira", "CSV import for gap owners"], ["GitHub Issues", "Issue export for gap owners"],
];

export function IntegrationsView({ ctx }: { ctx: Ctx }) {
  const { state, act, busy } = ctx;
  const [tab, setTab] = useState<"scanners" | "activity" | "benchmark">("scanners");
  const [asset, setAsset] = useState(state.assets[0]?.id ?? "");
  const [mode, setMode] = useState<"import" | "rescan">("import");
  const file = useRef<HTMLInputElement>(null);

  const upload = async (list: FileList | null) => {
    if (!list?.length) return;
    try {
      const files = await Promise.all([...list].map(async (f) => ({ name: f.name, content: JSON.parse(await f.text()) })));
      if (mode === "import") await act<{ imported: number; opened: number }>("import", "/api/import", { asset, files }, (r) => `Imported ${r.imported} findings, opened ${r.opened} gaps`);
      else await act<{ closed: string[] }>("import", "/api/rescan", { asset, files }, (r) => `Rescan applied: ${r.closed.length} gaps closed`);
    } catch { alert("That file is not valid JSON."); }
    if (file.current) file.current.value = "";
  };
  const count = (n: string) => Object.entries(state.summary.scanners).filter(([k]) => k === n || k.startsWith(n + ":")).reduce((a, [, v]) => a + v, 0);
  const b = state.bench;

  return (
    <Page title="Integrations" subtitle="The scanners PatchGap reads from and the tools it hands work to."
      actions={<Segmented value={tab} onChange={setTab} options={[{ value: "scanners", label: "Connections" }, { value: "activity", label: "Activity" }, { value: "benchmark", label: "Benchmark" }]} />}>
      {tab === "scanners" && (<>
        <Card flush title="Scanners" subtitle="Import any report, or run installed scanners from the CLI" actions={<>
          <select aria-label="Asset" value={asset} onChange={(e) => setAsset(e.target.value)} className="h-8 rounded-md border border-line bg-elevated px-2 text-[12.5px]">
            {state.assets.map((a) => <option key={a.id} value={a.id}>{a.id}</option>)}
          </select>
          <Segmented value={mode} onChange={setMode} options={[{ value: "import", label: "New scan" }, { value: "rescan", label: "Rescan" }]} />
          <input ref={file} type="file" accept=".json,.sarif" multiple hidden onChange={(e) => upload(e.target.files)} />
          <Button variant="primary" disabled={!!busy} onClick={() => file.current?.click()}>Import report</Button>
        </>}>
          {state.integrations.adapters.map((a) => (
            <div key={a.name} className="grid grid-cols-[160px_1fr_120px_170px] items-center gap-4 border-b border-line px-5 py-3.5 last:border-0">
              <span className="font-medium">{a.label}</span>
              <span className="text-muted">{a.purpose}</span>
              <span className="text-fg-2 num">{count(a.name)} finding{count(a.name) === 1 ? "" : "s"}</span>
              <span className="text-right">
                {a.ready ? <Badge tone="ok" dot mono={false}>{a.auth ? "Connected" : "Live scanning ready"}</Badge> : <Badge mono={false}>Report import</Badge>}
              </span>
            </div>))}
        </Card>
        <div className="grid grid-cols-2 items-start gap-6">
          <Card flush title="Outputs">
            {OUTPUTS.map(([n, d]) => (
              <div key={n} className="flex justify-between border-b border-line px-5 py-3 last:border-0"><span className="font-medium">{n}</span><span className="text-muted">{d}</span></div>))}
          </Card>
          <Card flush title="Threat intelligence">
            <div className="flex justify-between border-b border-line px-5 py-3"><span className="font-medium">CISA KEV</span><span className="mono text-[12px] text-muted">{state.integrations.intel.kev_version}</span></div>
            <div className="flex justify-between border-b border-line px-5 py-3"><span className="font-medium">FIRST EPSS</span><span className="mono text-[12px] text-muted">{state.integrations.intel.epss_date.slice(0, 10)}</span></div>
            <div className="flex justify-between px-5 py-3"><span className="font-medium">Source</span><span className="text-muted">{state.integrations.intel.source === "bundled-snapshot" ? "Bundled offline snapshot" : "Refreshed feed"}</span></div>
          </Card>
        </div>
      </>)}
      {tab === "activity" && (
        <Card flush title="Audit trail" actions={<Badge tone={state.audit_ok ? "ok" : "bad"} dot mono={false}>{state.audit_ok ? "Chain verified" : "Chain broken"}</Badge>}>
          {state.audit.map((e) => (
            <div key={e.seq} className="grid grid-cols-[130px_150px_110px_1fr] gap-4 border-b border-line px-5 py-2.5 text-[12.5px] last:border-0">
              <span className="text-muted num">{when(e.time)}</span><span className="mono text-[12px] text-fg-2">{e.action}</span><span className="mono truncate text-[12px] text-muted">{e.subject}</span><span className="truncate text-fg-2">{e.detail}</span>
            </div>))}
        </Card>)}
      {tab === "benchmark" && (
        <Card title="Rule benchmark" subtitle="Every built-in template against synthetic attack-like and benign events"
          actions={<Button variant="primary" disabled={!!busy} onClick={() => act<Bench>("bench", "/api/bench", { runs: 1 })}>{busy === "bench" ? "Running…" : "Run benchmark"}</Button>}>
          {!b ? <p className="text-muted">Run the benchmark to measure detection, false positives and speed on this machine.</p> : (
            <div className="grid grid-cols-4 gap-6">
              {[["Templates passing", `${b.validated}/${b.templates}`], ["Detection rate", `${(b.detection_rate * 100).toFixed(1)}%`],
                ["False positives", `${b.false_positives} / ${b.benign.toLocaleString()}`], ["Replay speed", `${Math.round(b.evaluations_per_sec / 1000)}k evals/s`]].map(([k, v]) => (
                <div key={k}><div className="text-[12px] text-muted">{k}</div><div className="mt-1.5 text-[20px] font-semibold num">{v}</div></div>))}
            </div>)}
        </Card>)}
      {state.dataset === "sample" && tab === "activity" && (
        <div className="flex justify-end"><Button variant="ghost" onClick={() => act("reset", "/api/reset", {}, () => "Sample workspace reset")}>Reset sample workspace</Button></div>)}
    </Page>
  );
}
