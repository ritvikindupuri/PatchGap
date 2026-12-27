import type { ReactNode } from "react";
import { Check, Copy } from "lucide-react";
import { useState } from "react";

export function cx(...parts: (string | false | null | undefined)[]) {
  return parts.filter(Boolean).join(" ");
}

export function Card({ children, className, title, subtitle, actions, flush }: {
  children: ReactNode; className?: string; title?: ReactNode; subtitle?: ReactNode; actions?: ReactNode; flush?: boolean;
}) {
  return (
    <section className={cx("rounded-lg border border-line bg-surface shadow-[0_1px_2px_rgba(17,24,39,0.04)]", className)}>
      {(title || actions) && (
        <header className="flex h-12 items-center justify-between gap-3 border-b border-line px-5">
          <div className="flex min-w-0 items-baseline gap-2">
            <h2 className="truncate text-[13px] font-semibold tracking-[-0.005em] text-fg">{title}</h2>
            {subtitle && <span className="truncate text-[12px] text-muted">{subtitle}</span>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={flush ? "" : "p-5"}>{children}</div>
    </section>
  );
}

type Tone = "ok" | "warn" | "bad" | "neutral" | "accent";

const toneText: Record<Tone, string> = {
  ok: "text-ok",
  warn: "text-warn",
  bad: "text-bad",
  neutral: "text-fg-2",
  accent: "text-accent",
};
const toneDot: Record<Tone, string> = {
  ok: "bg-ok",
  warn: "bg-warn",
  bad: "bg-bad",
  neutral: "bg-muted",
  accent: "bg-accent",
};

const toneBg: Record<Tone, string> = {
  ok: "border-teal-200 bg-teal-50",
  warn: "border-amber-200 bg-amber-50",
  bad: "border-red-200 bg-red-50",
  neutral: "border-line bg-elevated",
  accent: "border-indigo-200 bg-accent-soft",
};

export function Badge({ children, tone = "neutral", dot = false, mono = true, className }: {
  children: ReactNode; tone?: Tone; dot?: boolean; mono?: boolean; className?: string;
}) {
  return (
    <span
      className={cx(
        "inline-flex h-[20px] items-center gap-1.5 rounded-[5px] border px-1.5 text-[11px] font-medium leading-none whitespace-nowrap",
        mono && "font-mono",
        toneText[tone],
        toneBg[tone],
        className,
      )}
    >
      {dot && <span className={cx("h-1.5 w-1.5 rounded-full", toneDot[tone])} />}
      {children}
    </span>
  );
}

export function Button({ children, onClick, variant = "secondary", disabled, className, type = "button" }: {
  children: ReactNode; onClick?: () => void; variant?: "primary" | "secondary" | "ghost"; disabled?: boolean; className?: string; type?: "button" | "submit";
}) {
  const styles = {
    primary: "bg-accent text-white hover:bg-accent-strong border-transparent font-medium",
    secondary: "bg-surface text-fg border-line-strong hover:bg-elevated",
    ghost: "bg-transparent text-fg-2 border-transparent hover:bg-elevated hover:text-fg",
  }[variant];
  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled}
      className={cx(
        "inline-flex h-8 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border px-3 text-[12.5px] transition-colors disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-accent/60",
        styles,
        className,
      )}
    >
      {children}
    </button>
  );
}

export function Segmented<T extends string>({ value, onChange, options }: {
  value: T; onChange: (v: T) => void; options: { value: T; label: string }[];
}) {
  return (
    <div className="inline-flex h-7 items-center rounded-md border border-line bg-elevated p-0.5">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          onClick={() => onChange(o.value)}
          className={cx(
            "h-[22px] rounded-[4px] px-2 text-[11.5px] font-medium transition-colors",
            value === o.value ? "bg-surface text-accent-strong shadow-[0_1px_2px_rgba(17,24,39,0.12)]" : "text-muted hover:text-fg-2",
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function MetricStrip({ items }: { items: { label: string; value: ReactNode; hint?: ReactNode }[] }) {
  return (
    <div className="grid grid-cols-4 overflow-hidden rounded-lg border border-line bg-surface shadow-[0_1px_2px_rgba(17,24,39,0.04)]">
      {items.map((it, i) => (
        <div key={it.label} className={cx("px-5 py-4", i > 0 && "border-l border-line")}>
          <div className="text-[11px] font-medium uppercase tracking-[0.06em] text-muted">{it.label}</div>
          <div className="mt-2 flex h-7 items-center text-[20px] font-semibold leading-none tracking-[-0.02em] text-fg num">{it.value}</div>
          {it.hint && <div className="mt-1.5 truncate text-[11.5px] text-muted">{it.hint}</div>}
        </div>
      ))}
    </div>
  );
}

export function CopyButton({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      title="Copy"
      onClick={() => {
        navigator.clipboard?.writeText(text).catch(() => undefined);
        setDone(true);
        setTimeout(() => setDone(false), 1200);
      }}
      className="inline-flex h-6 w-6 items-center justify-center rounded text-muted hover:bg-elevated hover:text-fg"
    >
      {done ? <Check size={13} /> : <Copy size={13} />}
    </button>
  );
}

export function Empty({ icon, title, hint }: { icon?: ReactNode; title: string; hint?: string }) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-14 text-center">
      {icon && <div className="mb-3 flex h-9 w-9 items-center justify-center rounded-md border border-line bg-elevated text-muted">{icon}</div>}
      <div className="text-[13px] font-medium text-fg-2">{title}</div>
      {hint && <div className="mt-1 max-w-[340px] text-[12px] text-muted">{hint}</div>}
    </div>
  );
}

export function Spinner({ className }: { className?: string }) {
  return (
    <span className={cx("inline-block h-3.5 w-3.5 animate-spin rounded-full border-[1.5px] border-current border-r-transparent", className)} />
  );
}

export function KV({ k, v, mono = true }: { k: string; v: ReactNode; mono?: boolean }) {
  return (
    <div className="grid grid-cols-[128px_1fr] items-start gap-3 py-[5px]">
      <div className="text-[12px] text-muted">{k}</div>
      <div className={cx("min-w-0 break-words text-[12px] text-fg-2", mono && "font-mono")}>{v}</div>
    </div>
  );
}

export function shortHash(h?: string, n = 12) {
  return h ? h.slice(0, n) : "—";
}
