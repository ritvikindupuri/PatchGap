import { useCallback, useEffect, useState, type ReactNode } from "react";
import { Bot, ListChecks, Plug, ScanSearch } from "lucide-react";
import { api } from "./api";
import { Logo } from "./components/Logo";
import { cx, Spinner } from "./components/ui";
import type { State } from "./types";
import { GapsView } from "./views/GapsView";
import { FindingsView } from "./views/FindingsView";
import { IntegrationsView } from "./views/IntegrationsView";
import { AgentView } from "./views/AgentView";

const NAV = [
  { id: "gaps", label: "Patch gaps", icon: ListChecks },
  { id: "findings", label: "Findings", icon: ScanSearch },
  { id: "integrations", label: "Integrations", icon: Plug },
  { id: "assistant", label: "Assistant", icon: Bot },
] as const;
type View = (typeof NAV)[number]["id"];

export type Ctx = {
  state: State;
  busy: string;
  act: <T>(key: string, path: string, body: unknown, done?: (r: T) => string) => Promise<T | undefined>;
  refresh: () => Promise<void>;
  openGap: (id: string) => void;
};

export function Page({ title, subtitle, actions, children }: { title: ReactNode; subtitle?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  return (
    <div className="mx-auto w-full max-w-[1180px] px-10 py-8">
      <header className="mb-6 flex items-end justify-between gap-6">
        <div className="min-w-0">
          <h1 className="text-[22px] font-semibold tracking-[-0.02em]">{title}</h1>
          {subtitle && <p className="mt-1.5 text-[13.5px] text-muted">{subtitle}</p>}
        </div>
        {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
      </header>
      <div className="space-y-5">{children}</div>
    </div>
  );
}

function initial(): View {
  const h = location.hash.slice(1);
  return (NAV.find((n) => n.id === h)?.id ?? "gaps") as View;
}

export default function App() {
  const [view, setView] = useState<View>(initial);
  const [gapId, setGapId] = useState<string | null>(null);
  const [state, setState] = useState<State | null>(null);
  const [busy, setBusy] = useState("");
  const [toast, setToast] = useState<{ text: string; bad?: boolean } | null>(null);

  const refresh = useCallback(async () => setState(await api<State>("/api/state")), []);
  useEffect(() => { refresh().catch((e) => setToast({ text: String(e.message), bad: true })); }, [refresh]);
  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 4000);
    return () => clearTimeout(t);
  }, [toast]);

  const go = (v: View) => { setView(v); setGapId(null); history.replaceState(null, "", "#" + v); };
  const act: Ctx["act"] = async (key, path, body, done) => {
    setBusy(key);
    try {
      const r = await api<any>(path, body);
      await refresh();
      if (done) setToast({ text: done(r) });
      return r;
    } catch (e) {
      setToast({ text: (e as Error).message, bad: true });
    } finally {
      setBusy("");
    }
  };

  return (
    <div className="flex h-full">
      <aside className="flex w-[220px] shrink-0 flex-col border-r border-line bg-surface">
        <div className="flex items-center gap-2.5 px-5 py-5">
          <Logo />
          <span className="text-[15px] font-semibold tracking-[-0.01em]">PatchGap</span>
        </div>
        <nav className="mt-2 space-y-0.5 px-3">
          {NAV.map((n) => (
            <button key={n.id} onClick={() => go(n.id)}
              className={cx("flex h-9 w-full items-center gap-2.5 rounded-md px-3 text-[13px] transition-colors",
                view === n.id ? "bg-accent-soft font-medium text-accent-strong" : "text-muted hover:bg-elevated/60 hover:text-fg-2")}>
              <n.icon size={16} strokeWidth={1.75} />
              {n.label}
              {n.id === "gaps" && state && <span className="ml-auto text-[11.5px] text-muted num">{state.summary.gaps_open}</span>}
            </button>
          ))}
        </nav>
        <div className="mt-auto border-t border-line px-5 py-4 text-[11.5px] text-muted">
          {state?.dataset === "sample" ? "Sample workspace" : "Workspace"}
          {state && <div className="mt-0.5 text-faint">{state.summary.assets} assets · {state.summary.findings} findings</div>}
        </div>
      </aside>
      <main className="min-w-0 flex-1 overflow-y-auto">
        {!state ? (
          <div className="flex h-full items-center justify-center text-muted"><Spinner /></div>
        ) : (() => {
          const ctx: Ctx = { state, busy, act, refresh, openGap: (id) => { go("gaps"); setGapId(id); } };
          if (view === "gaps") return <GapsView ctx={ctx} gapId={gapId} setGapId={setGapId} />;
          if (view === "findings") return <FindingsView ctx={ctx} />;
          if (view === "integrations") return <IntegrationsView ctx={ctx} />;
          return <AgentView ctx={ctx} />;
        })()}
      </main>
      {toast && (
        <div role="status" className={cx("fixed right-6 bottom-6 rounded-md border bg-surface px-4 py-2.5 text-[13px] shadow-lg",
          toast.bad ? "border-bad/40 text-bad" : "border-line-strong text-fg")}>{toast.text}</div>
      )}
    </div>
  );
}
