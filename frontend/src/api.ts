export async function api<T>(path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, body === undefined ? undefined : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data as T;
}

export const SCANNER_LABEL: Record<string, string> = {
  snyk: "Snyk", trivy: "Trivy", grype: "Grype", "osv-scanner": "OSV-Scanner", gitleaks: "Gitleaks", checkov: "Checkov",
};
export function scannerLabel(s: string) {
  return SCANNER_LABEL[s] || (s.startsWith("sarif:") ? "SARIF" : s);
}
export function day(iso: string) {
  return iso ? new Date(iso).toLocaleDateString(undefined, { month: "short", day: "numeric", timeZone: "UTC" }) : "—";
}
export function when(iso: string) {
  return iso ? new Date(iso).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "—";
}
