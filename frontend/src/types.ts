export type Rule = {
  id: string; title: string; origin: string; confidence: string; category: string; status: string;
  formats: Record<string, string>;
  validation: null | { passed: boolean; attacks: number; detected: number; benign: number; false_positives: number; error?: string };
};
export type Control = { id: string; kind: string; title: string; detail: string; status: string; manifest: string };
export type Hit = { time: string; rule: string; title: string; source_ip: string; event: Record<string, unknown> };
export type Intel = { kev: boolean; epss: number | null; ransomware: boolean };
export type Priority = { score: number; tier: string; serious: boolean; reasons: string[] };
export type Gap = {
  id: string; cve: string; asset: string; title: string; package: string; version: string; fixed_version: string;
  severity: string; cvss: number | null; cwes: string[]; scanners: string[]; owner: string; exposure: string;
  criticality: string; intel: Intel; priority: Priority; blocker: string; opened: string; deadline: string;
  closed: string; status: string; coverage: string; coverage_reason: string; rules: Rule[]; controls: Control[]; hits: Hit[];
};
export type Finding = {
  id: string; vuln_id: string; title: string; severity: string; asset: string; kind: string; cvss: number | null;
  package: string; version: string; fixed_version: string; location: string; description: string; scanners: string[];
  sources: { scanner: string; id: string; target: string }[]; intel: Intel; priority: Priority; owner: string; exposure: string;
};
export type Adapter = { name: string; label: string; purpose: string; modes: string[]; live: boolean; installed: boolean; token_env: string; auth?: string; ready: boolean };
export type Bench = {
  templates: number; validated: number; attacks: number; detected: number; detection_rate: number; benign: number;
  false_positives: number; build_ms_p50: number; pipeline_ms: number; replay_ms: number; evaluations_per_sec: number;
};
export type State = {
  dataset: string;
  summary: { findings: number; raw_findings: number; multi_scanner: number; kev: number; gaps_open: number; gaps_closed: number;
    covered: number; uncovered: number; rules: number; rules_validated: number; controls: number; hits: number; assets: number;
    scanners: Record<string, number> };
  gaps: Gap[]; findings: Finding[];
  assets: { id: string; name: string; owner: string }[];
  scans: { scanner: string; asset: string; target: string; origin: string; count: number; time: string }[];
  replay: null | { source: string; events: number; rules: number; hits: number; gaps_flagged: number; time: string };
  audit: { seq: number; time: string; action: string; subject: string; detail: string }[];
  audit_ok: boolean;
  integrations: { adapters: Adapter[]; intel: { kev_version: string; epss_date: string; source: string } };
  agent: { mode: string; model: string };
  bench: Bench | null;
};
export type AgentReply = { mode: string; model: string; answer: string; tool_calls: { name: string; arguments: Record<string, unknown>; summary: string; duration_ms: number }[] };
