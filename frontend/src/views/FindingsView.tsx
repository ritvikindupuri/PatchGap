import { Fragment, useMemo, useState } from "react";
import { ChevronRight, Search } from "lucide-react";
import { Page, type Ctx } from "../App";
import { scannerLabel } from "../api";
import { Badge, Button, Card, cx, Empty, KV, Segmented } from "../components/ui";

import { FindingCharts, SEVERITY } from "../components/Charts";

function Severity({ s }: { s: string }) {
  const color = SEVERITY.find((x) => x.key === s)?.color ?? "#94a3b8";
  return (
    <span className="inline-flex items-center gap-1.5 text-[12.5px] text-fg-2 capitalize">
      <span className="h-2 w-2 rounded-full" style={{ background: color }} />{s}
    </span>
  );
}

export function FindingsView({ ctx }: { ctx: Ctx }) {
  const { state } = ctx;
  const [q, setQ] = useState("");
  const [kind, setKind] = useState("all");
  const [scanner, setScanner] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const scanners = Object.keys(state.summary.scanners).sort();
  const rows = useMemo(() => state.findings.filter((f) =>
    (kind === "all" || (kind === "vulnerability" ? f.kind === "vulnerability" : f.kind !== "vulnerability")) &&
    (!scanner || f.scanners.includes(scanner)) &&
    (!q || `${f.vuln_id} ${f.title} ${f.package} ${f.asset}`.toLowerCase().includes(q.toLowerCase()))), [state.findings, q, kind, scanner]);

  return (
    <Page title="Findings" subtitle={`${state.summary.findings} unique findings merged from ${state.summary.raw_findings} scanner reports.`}>
      <FindingCharts findings={state.findings} scanners={state.summary.scanners} scanner={scanner} onScanner={setScanner} />
      <div className="flex items-center gap-3">
        <label className="flex h-8 flex-1 items-center gap-2 rounded-md border border-line bg-surface px-3">
          <Search size={14} className="text-muted" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search CVE, package or asset" className="w-full bg-transparent text-[13px] outline-none placeholder:text-faint" />
        </label>
        <select aria-label="Scanner" value={scanner} onChange={(e) => setScanner(e.target.value)} className="h-8 rounded-md border border-line bg-surface px-2 text-[12.5px] text-fg-2">
          <option value="">All scanners</option>
          {scanners.map((s) => <option key={s} value={s}>{scannerLabel(s)}</option>)}
        </select>
        <Segmented value={kind} onChange={setKind} options={[{ value: "all", label: "All" }, { value: "vulnerability", label: "Vulnerabilities" }, { value: "other", label: "Code, config & secrets" }]} />
      </div>
      <Card flush>
        {rows.length === 0 ? <Empty title="No matching findings" /> : (
          <table className="w-full text-left [&_td]:pr-5 [&_th]:pr-5">
            <thead className="text-[11.5px] text-muted"><tr className="border-b border-line">
              <th className="py-2.5 pl-5 font-medium">Finding</th><th className="font-medium">Severity</th><th className="font-medium">Asset</th>
              <th className="font-medium">EPSS</th><th className="font-medium">Reported by</th><th className="w-10" /></tr></thead>
            <tbody>
              {rows.map((f) => {
                const gap = state.gaps.find((g) => g.cve === f.vuln_id && g.asset === f.asset);
                return (
                  <Fragment key={f.id}>
                    <tr onClick={() => setOpen(open === f.id ? null : f.id)} className="cursor-pointer border-b border-line hover:bg-elevated/60">
                      <td className="max-w-[360px] py-3 pl-5">
                        <div className="flex items-center gap-2"><span className="mono text-[12.5px]">{f.vuln_id}</span>{f.intel.kev && <Badge tone="bad">KEV</Badge>}</div>
                        <div className="mt-0.5 truncate text-[12px] text-muted">{f.package ? `${f.package.split(":").pop()} ${f.version}` : f.title}</div>
                      </td>
                      <td><Severity s={f.severity} /></td>
                      <td className="text-fg-2">{f.asset}</td>
                      <td className="mono text-[12px] text-fg-2">{f.intel.epss == null ? "—" : f.intel.epss.toFixed(2)}</td>
                      <td><div className="flex flex-wrap gap-1">{f.scanners.map((s) => <Badge key={s} mono={false}>{scannerLabel(s)}</Badge>)}</div></td>
                      <td className="pr-4 text-faint"><ChevronRight size={15} className={cx("transition-transform", open === f.id && "rotate-90")} /></td>
                    </tr>
                    {open === f.id && (
                      <tr className="border-b border-line bg-canvas/50"><td colSpan={6} className="px-5 py-4">
                        <div className="grid grid-cols-2 gap-8">
                          <div>
                            <div className="font-medium">{f.title}</div>
                            {f.description !== f.title && <p className="mt-1.5 line-clamp-4 text-[12.5px] leading-relaxed text-muted">{f.description}</p>}
                            {gap && <Button className="mt-3" onClick={() => ctx.openGap(gap.id)}>Open patch gap</Button>}
                          </div>
                          <div>
                            <KV k="Type" v={f.kind} mono={false} />
                            <KV k="CVSS" v={f.cvss ?? "—"} />
                            {f.fixed_version && <KV k="Fixed in" v={f.fixed_version} />}
                            <KV k="Location" v={f.location || "—"} />
                            <KV k="Sources" v={<div className="space-y-0.5">{f.sources.map((s, i) => <div key={i}>{scannerLabel(s.scanner)} · {s.id}</div>)}</div>} />
                          </div>
                        </div>
                      </td></tr>)}
                  </Fragment>);
              })}
            </tbody>
          </table>)}
      </Card>
    </Page>
  );
}
