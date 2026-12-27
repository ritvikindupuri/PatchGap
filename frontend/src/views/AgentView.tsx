import { useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { ChevronRight } from "lucide-react";
import { Page, type Ctx } from "../App";
import { Badge, Button, Card, cx, Spinner } from "../components/ui";
import type { AgentReply } from "../types";

const PROMPTS = [
  "Which patch gap should we handle first, and why?",
  "Summarize CVE-2021-44228 and whether its rules passed validation.",
  "Do any past logs suggest earlier exploitation?",
  "Which gaps have no detection coverage?",
];

export function AgentView({ ctx }: { ctx: Ctx }) {
  const { state, act, busy } = ctx;
  const [q, setQ] = useState("");
  const [reply, setReply] = useState<AgentReply | null>(null);
  const [open, setOpen] = useState<number | null>(null);
  const ask = async (text: string) => {
    if (!text.trim()) return;
    setQ(text); setOpen(null);
    const r = await act<AgentReply>("agent", "/api/agent", { question: text });
    if (r) setReply(r);
  };
  const shown = reply ?? state.agent;
  const live = shown.mode !== "offline-deterministic";
  return (
    <Page title="Assistant" subtitle="Ask about your patch gaps. The assistant advises and drafts; it never deploys anything."
      actions={<Badge tone={live ? "ok" : "neutral"} dot>{live ? shown.model : "offline mode"}</Badge>}>
      <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); ask(q); }}>
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Ask PatchGap…"
          className="h-10 flex-1 rounded-md border border-line bg-surface px-4 text-[13.5px] outline-none placeholder:text-faint focus:border-line-strong" />
        <Button type="submit" variant="primary" className="h-10 px-5" disabled={!!busy}>Ask</Button>
      </form>
      <div className="flex flex-wrap gap-2">
        {PROMPTS.map((p) => <button key={p} disabled={!!busy} onClick={() => ask(p)}
          className="rounded-full border border-line bg-surface px-3 py-1.5 text-[12.5px] text-fg-2 hover:border-accent/40 hover:bg-accent-soft hover:text-accent-strong">{p}</button>)}
      </div>
      {busy === "agent" && <div className="flex items-center gap-2 text-muted"><Spinner /> Thinking…</div>}
      {reply && busy !== "agent" && (<>
        <Card><div className="md text-[13.5px]"><ReactMarkdown remarkPlugins={[remarkGfm]}>{reply.answer}</ReactMarkdown></div></Card>
        <Card flush title="Tool calls" subtitle={`${reply.mode} · ${reply.model}`}>
          {reply.tool_calls.map((t, i) => (
            <div key={i} className="border-b border-line last:border-0">
              <button onClick={() => setOpen(open === i ? null : i)} className="flex w-full items-center gap-3 px-5 py-3 text-left hover:bg-elevated/60">
                <ChevronRight size={14} className={cx("text-faint transition-transform", open === i && "rotate-90")} />
                <span className="mono text-[12px]">{t.name}</span>
                <span className="truncate text-[12.5px] text-muted">{t.summary}</span>
              </button>
              {open === i && <div className="border-t border-line bg-canvas px-5 py-3"><div className="text-[11.5px] text-muted">Arguments</div>
                <pre className="mono mt-1 text-[12px] text-fg-2">{JSON.stringify(t.arguments, null, 2)}</pre></div>}
            </div>))}
        </Card>
      </>)}
    </Page>
  );
}
