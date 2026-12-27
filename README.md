<p align="center">
  <img src="docs/assets/logo.png" alt="PatchGap icon" width="110" />
</p>

<h1 align="center">PatchGap</h1>

<p align="center">
  <strong>Vulnerability coverage for the time before a patch: merge scanner findings, draft and test detection rules, suggest compensating controls, check past logs for exploitation, and retire it all once a rescan confirms the fix</strong>
</p>

<p align="center">
  <a href="#overview">Overview</a> &bull;
  <a href="#key-features">Key Features</a> &bull;
  <a href="#system-architecture">System Architecture</a> &bull;
  <a href="#tech-stack">Tech Stack</a> &bull;
  <a href="#setup-instructions">Setup Instructions</a> &bull;
  <a href="#usage-guide">Usage Guide</a> &bull;
  <a href="#benchmarks--audit-results">Benchmarks &amp; Audit Results</a> &bull;
  <a href="#known-limits">Known Limits</a> &bull;
  <a href="docs/RESULTS.md">Full Results</a> &bull;
  <a href="docs/PatchGap_Technical_Documentation.pdf">Technical Documentation (PDF)</a>
</p>

---

## Overview

Finding a serious vulnerability is the easy part. Patching it often waits on a change freeze, a vendor, or a risky upgrade, and during that wait the exposed service usually has no specific detection watching it. Security teams also juggle overlapping results from several scanners and have to work out which findings deserve temporary protection.

**PatchGap** covers that window. It pulls findings from the scanners a team already runs, merges duplicates, adds asset context and exploitation intelligence, and opens a tracked patch gap for each serious CVE that cannot be fixed yet. For each gap it drafts detection rules and compensating controls, tests the rules against log events, replays historical logs for signs of earlier exploitation, and closes the gap and retires the temporary measures when a rescan shows the CVE is gone. It ships as a Python CLI, a local web dashboard and a built-in AI assistant.

The idea builds on Andrew Jones's [The Vulnerability Project I Want to See in SOC Interviews](https://www.youtube.com/watch?v=1jBwJzejPso).

| Need | How PatchGap handles it |
|------|-------------------------|
| One view across several scanners | Snyk, Trivy, Grype, OSV-Scanner, Gitleaks, Checkov and SARIF results are normalized and deduplicated, with every reporting scanner kept |
| Know what matters most | Findings are combined with asset owner, exposure and criticality, CISA KEV and EPSS |
| Protect a service while the patch waits | Curated detection rules and WAF, network, configuration and Kubernetes admission controls |
| Trust the rules before using them | Each rule is run through a rule engine against attack-like and benign events and is validated only if it passes |
| Check whether it was already exploited | Validated rules are replayed over historical logs |
| Clean up after the fix | A rescan that no longer finds the CVE closes the gap and retires its rules and controls |

---

## Key Features

* **Multi-Scanner Ingestion and Deduplication:**
  PatchGap drives Snyk (dependency, code and container scans, plus the Snyk REST API), Trivy (filesystem, image, secret and misconfiguration scans), Grype, OSV-Scanner, Gitleaks and Checkov, and imports saved reports from any of them or any SARIF producer. Duplicate findings on the same asset are merged into one record that lists every scanner that reported it. New scanners plug in through an adapter registry, and secret values found by scanners are never stored.

* **Risk Context from Assets, KEV and EPSS:**
  Each finding is joined with the asset's owner, exposure and criticality and enriched with CISA KEV and FIRST EPSS. A bundled offline snapshot keeps this working without network access, and the feeds can be refreshed on demand.

* **Tracked Patch Gaps:**
  Serious CVEs with no available fix or a recorded patch blocker become patch gaps with a priority tier, an owner, a deadline and a status. Internet-facing known-exploited vulnerabilities get the shortest deadlines.

* **Detection Rules for Existing Tools:**
  Curated templates cover 48 well-known and widely exploited CVEs, and generic templates cover vulnerability classes that can be observed in logs, including path traversal, SQL injection, command injection, SSRF, XSS, XXE, prototype pollution, CRLF injection, eval injection, LDAP injection and server-side template injection. Rules are produced as Sigma, Microsoft Sentinel KQL and Splunk SPL, and as Falco rules for process and network events. When a CVE has no dependable detection, PatchGap says so instead of inventing one.

* **Compensating Controls:**
  Each gap comes with suggested temporary protections: ModSecurity-style WAF rules, Kubernetes network policies, Kyverno admission policies and configuration workarounds, which an operator can review and accept.

* **Rule Validation:**
  A built-in Sigma evaluation engine runs every rule against attack-like events and benign look-alike traffic. A rule is marked validated only when it catches all attack-like events, raises no false positives and converts cleanly to the SIEM formats.

* **Historical Log Replay:**
  Validated rules are replayed over past logs for the affected asset, and matching events are flagged as possible earlier exploitation.

* **Rescan-Verified Closure:**
  Re-running a scanner or importing a fresh report closes a gap once every scanner that reported the CVE no longer finds it. Its rules and controls are retired, and a CVE that comes back reopens the gap.

* **Handoff, Export and Audit Trail:**
  PatchGap exports a report, the validated rule files and the control manifests, and prepares owner tickets for Jira or GitHub Issues. Every change is recorded in a SHA-256 hash-chained audit trail.

* **Built-In AI Assistant:**
  A tool-using assistant answers questions about gaps, findings, rules and replay results, and can propose a detection draft that must pass the same validation. It uses Google Gemini (`gemini-3.5-flash-lite`) when a key is set, can optionally use OpenAI, and falls back to a deterministic offline mode. It only advises and drafts and never deploys anything.

* **MCP Server for AI Assistants:**
  A local Model Context Protocol server lets assistants such as Claude Desktop, Cursor and VS Code search findings, inspect patch gaps, read detection rules and compensating controls, and look up KEV and EPSS data. Optional state-changing tools import reports, run scans and open gaps, and a read-only mode turns them off. The server runs over stdio without opening a network port and redacts credentials from its responses.

* **Local Dashboard:**
  `patchgap ui` serves a dashboard for working through patch gaps, reviewing findings and scanner sources, managing integrations and talking to the assistant. Charts show detection coverage, gaps by priority, upcoming deadlines, and findings by severity and scanner.

---

## System Architecture

<p align="center">
  <img src="docs/assets/architecture.png" alt="PatchGap architecture" width="100%" />
</p>

*Figure 1: PatchGap merges findings from external scanners, enriches them with threat intelligence, tracks patch gaps, drafts and validates detections in an isolated lab, replays historical logs, and exports only validated rules to the team's SIEM and ticketing tools.*

1. **Collect Scanner Findings:** The **Security Scanners** (Snyk, Trivy, Grype, OSV-Scanner, Gitleaks, Checkov or any SARIF producer) are run live or their saved reports are imported. The **Finding Merger** normalizes each result and folds duplicates for the same asset and CVE into one finding that lists all of its sources.
2. **Add Threat Intelligence:** The Finding Merger attaches CISA KEV status and EPSS scores from **Threat Intelligence**, using the bundled snapshot or a refreshed feed, together with the asset's owner, exposure and criticality.
3. **Open and Track Gaps:** Enriched findings flow to the **Gap Tracker**, which scores them and opens a patch gap with an owner and deadline for each serious CVE that cannot be patched yet. The same tracker handles rescans and closes gaps whose CVE is gone.
4. **Draft Detections and Controls:** Open gaps go to the **Rule Builder**, which selects a CVE-specific or class-level template, or records that no reliable detection exists, and proposes matching compensating controls.
5. **Validate the Rules:** The **Rule Validator** evaluates each drafted rule with the Sigma engine against attack-like and benign events and converts it with pySigma. Only rules that pass are marked validated.
6. **Replay Historical Logs:** Validated rules are handed to **Log Replay**, which runs them over **Historical Logs** for the affected asset and flags possible earlier exploitation. Ingest records and flagged events are written to the **Audit Trail**.
7. **Export to Existing Tools:** Validated rules, controls, the report and owner tickets are exported for **SIEM and Ticketing**. Analysts work through the **Analyst Workspace** (CLI, dashboard and AI assistant) or an external **MCP Client** connected to the local **MCP Server**, and nothing is deployed to production automatically.

---

## Tech Stack

| Layer | Technology | Role |
|-------|------------|------|
| Language & CLI | Python 3.10+ (`argparse`, `subprocess`, `urllib.request`, `hashlib`) | Pipeline, scanner drivers, rule engine, audit chain, agent loop, CLI |
| Scanners | Snyk, Trivy, Grype, OSV-Scanner, Gitleaks, Checkov, SARIF 2.1.0 | Vulnerability, code, secret and misconfiguration findings |
| Threat intelligence | CISA KEV, FIRST EPSS | Exploitation context, with a bundled offline snapshot |
| Detection engineering | Sigma, pySigma, pySigma Splunk and Kusto backends, Falco | Rule authoring and conversion to SPL, KQL and Falco |
| Compensating controls | ModSecurity, Kubernetes NetworkPolicy, Kyverno | Temporary WAF, network and admission protections |
| Ticketing | Jira CSV import, GitHub Issues API | Handoff to gap owners |
| Web dashboard (server) | Python `http.server.ThreadingHTTPServer` | Serves the compiled dashboard and JSON API on `127.0.0.1:8470` |
| Web dashboard (frontend) | React 19 + TypeScript + Tailwind CSS 4 + `lucide-react` (Vite) | Patch gaps, Findings, Integrations and Assistant views |
| AI assistant | Google Gemini API (`gemini-3.5-flash-lite` default), optional OpenAI Chat Completions API | Tool-using analyst with an offline deterministic fallback |
| MCP server | Official MCP Python SDK (optional `mcp` extra) | Local stdio server for external AI assistants |
| Testing | `pytest` | 136 automated tests |

---

## Setup Instructions

### 1. Clone and install

```bash
git clone https://github.com/ritvikindupuri/PatchGap.git
cd PatchGap
python3 -m venv .venv
source .venv/bin/activate   # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

The bundled sample dataset works immediately with no scanner accounts:

```bash
patchgap demo
```

### 2. Set up Snyk (optional)

1. Install the Snyk CLI: `npm install -g snyk` (or follow the [Snyk CLI install guide](https://docs.snyk.io/developer-tools/snyk-cli/install-the-snyk-cli)).
2. Sign in with the Snyk CLI's browser login:

```bash
snyk auth
```

PatchGap then runs `snyk test`, `snyk code test` and `snyk container test` through that login. It only checks whether the CLI is signed in with `snyk whoami` and never reads or stores the CLI's credentials. Snyk Code has to be enabled for your Snyk organization.

Alternatively, export a Snyk API token, which takes precedence over the CLI login:

```bash
export SNYK_TOKEN="your-snyk-token"
```

`patchgap scan snyk api` calls the Snyk REST API directly and requires `SNYK_TOKEN`. For a non-US Snyk region, also set `SNYK_API` (for example `https://api.eu.snyk.io`).

### 3. Set up Trivy (optional)

Install a current release from the [Trivy installation guide](https://trivy.dev/latest/getting-started/installation/), for example:

```bash
brew install trivy   # macOS
```

Confirm it is on your PATH with `trivy --version`.

### 4. Add other scanners (optional)

Install any of [Grype](https://github.com/anchore/grype), [OSV-Scanner](https://github.com/google/osv-scanner), [Gitleaks](https://github.com/gitleaks/gitleaks) or [Checkov](https://github.com/bridgecrewio/checkov) (`pip install checkov`). Run `patchgap integrations` to see which ones are ready. A binary outside PATH can be pointed to with `PATCHGAP_<NAME>_BIN`, such as `PATCHGAP_OSV_SCANNER_BIN`.

### 5. Configure the AI assistant (Gemini by default)

1. Create an API key in [Google AI Studio](https://aistudio.google.com/apikey).
2. Export it:

```bash
export GEMINI_API_KEY="your-gemini-key"
```

**Windows (PowerShell):**
```powershell
$env:GEMINI_API_KEY = "your-gemini-key"
```

**Optional overrides:**
- `PATCHGAP_MODEL`: model name (default `gemini-3.5-flash-lite`). Keys on a paid Gemini tier can use `gemini-4-neon` or `gemini-4-carbon`.
- `PATCHGAP_FALLBACK_MODEL`: Gemini model used when the primary model is overloaded (default `gemini-3.5-flash-lite`; unused when it matches the primary model; set `none` to disable).
- `PATCHGAP_THINKING`: Gemini thinking level (default `low`).
- `PATCHGAP_PROVIDER=openai`: use OpenAI instead, with `OPENAI_API_KEY` (default model `gpt-4o-mini`).
- `PATCHGAP_API_BASE`: override the API endpoint of the selected provider.
- **No key set or API unavailable:** the assistant runs in `offline-deterministic` mode with no external calls.

---

## Usage Guide


### Try the sample workspace
```bash
patchgap demo
patchgap findings --scanner snyk
patchgap gaps
patchgap gap CVE-2021-44228
patchgap gap CVE-2021-44228 --rule kql
```

### Scan your own projects
```bash
patchgap assets patchgap/data/sample/assets.json   # or your own inventory in the same shape
patchgap scan snyk test ./service --asset checkout-api
patchgap scan snyk code ./service --asset checkout-api
patchgap scan snyk container myorg/service:1.0 --asset checkout-api
patchgap scan snyk api <ORG_ID> --asset checkout-api
patchgap scan trivy fs ./service --asset checkout-api
patchgap scan trivy image myorg/service:1.0 --asset checkout-api
patchgap scan grype dir ./service --asset checkout-api
patchgap scan osv-scanner source ./service --asset checkout-api
patchgap scan osv-scanner archive ./service.tar --asset checkout-api
patchgap scan gitleaks dir ./service --asset checkout-api
patchgap scan checkov dir ./infra --asset checkout-api
```

### Import saved reports
```bash
patchgap import snyk.json trivy.json results.sarif --asset checkout-api
```

### Open gaps, validate rules and replay logs
```bash
patchgap open                       # serious CVEs with a patch blocker or no fix
patchgap open --cve CVE-2022-42889  # track a specific CVE
patchgap validate
patchgap replay logs.jsonl          # JSON Lines using Sigma field names plus "asset" and "timestamp"
patchgap gap G-75BF25 --owner secops --deadline 2027-01-15
```

### Confirm fixes with a rescan
```bash
patchgap scan trivy fs ./service --asset checkout-api --rescan
patchgap rescan new-snyk.json new-trivy.json --asset checkout-api
patchgap rescan --sample
```

### Export and hand off
```bash
patchgap export patchgap-export
patchgap tickets jira
patchgap tickets github
patchgap tickets github --push owner/repo   # creates issues; needs GITHUB_TOKEN
patchgap intel refresh
patchgap audit
```

### Run the benchmark
```bash
patchgap bench --runs 5
```

### Ask the AI assistant
```bash
patchgap agent --ask "Which patch gap should we handle first, and why?"
patchgap agent --interactive
```

### Launch the dashboard
```bash
patchgap ui --port 8470
# Open http://127.0.0.1:8470
```

The dashboard bundle is prebuilt, so Node.js is only needed to change the UI:

```bash
cd frontend
npm install
npm run build
```

### Connect an AI assistant over MCP
```bash
pip install -e ".[mcp]"
patchgap --home ~/.patchgap mcp              # or: python -m patchgap.mcp_server
patchgap --home ~/.patchgap mcp --read-only  # query tools only
```

On Windows, `scripts\setup-windows.ps1` creates the environment and prints the client configuration. See [`docs/MCP.md`](docs/MCP.md) for Claude Desktop, Cursor and VS Code configs, the tool list and example prompts.

---

## Benchmarks & Audit Results

Full per-template results, live scanner output and the test list are in [`docs/RESULTS.md`](docs/RESULTS.md). The **[Technical Documentation PDF](docs/PatchGap_Technical_Documentation.pdf)** covers the architecture, scanner ingestion, detection validation and results.

| Metric | Result |
|--------|--------|
| Automated test suite (`pytest`) | **136 / 136 passed** |
| Detection templates validated | **50 / 50** |
| Detection rate on synthetic attack-like events | **100.0%** (358 / 358) |
| False positives on synthetic benign events | **0 / 27,006** |
| Rule build, conversion and validation (p50 / p95) | **8.44 ms / 12.22 ms** |
| Full sample pipeline | **176.2 ms** |
| Replay throughput | **223,832 rule evaluations/s** |
| Audit trail | **SHA-256 chain verified** (69 entries) |
| Live scanner integrations | Snyk, Trivy, Grype, OSV-Scanner, Gitleaks and Checkov verified live |
| Snyk integration | Live `snyk test` through the Snyk CLI login returned 44 findings on a sample project |
| Real-world scan validation | 8 real targets (Juice Shop, DVWA, GoVWA, nginx, Python, FathomK8) merged 6,552 reports into 4,061 findings. 159 of 3,571 CVEs (4.5%) got detection coverage, including CVE-specific coverage for the Vite KEV entry |
| Gemini assistant | Default model `gemini-3.5-flash-lite` verified live in the CLI and dashboard |

The benchmark events are synthetic and were written alongside the templates, so they confirm the rules behave as designed rather than measuring accuracy on production traffic.

---

## Known Limits

* **Snyk coverage:** `snyk test` and `snyk container test` were verified live. Snyk Code was not enabled on the free Snyk organization used for testing, and the REST API path was tested with sample output and a stubbed service. The REST API path needs `SNYK_TOKEN`.
* **Limited curated coverage:** CVE-specific templates exist for 48 CVEs. Other CVEs get a lower-confidence class template or no detection at all. On eight real-world targets, 95.5% of CVEs still had no detection coverage. The Vite KEV entry is covered; the OpenSSH KEV entry is not, because its dependable signature is a correlated sshd authentication sequence that the current single-event rules cannot observe. Most remaining uncovered CVEs are memory-safety or denial-of-service weaknesses, or have no CWE.
* **Deduplication limits:** Misconfigurations and secrets reported by different scanners under different rule IDs stay separate, as do non-CVE advisories that share no GHSA alias. Scanners also disagree on what to report, such as kernel headers or dev dependencies.
* **Synthetic validation:** Passing validation shows a rule matches its test events. Rules should still be tuned against real traffic before deployment.
* **Log schema:** Replay expects JSON events using Sigma field names. Sentinel output for web logs targets a custom `PatchGapWeb_CL` table, and Splunk output assumes the sourcetypes named in each query. Queries were generated by pySigma but not run inside Splunk or Sentinel.
* **Single-event rules:** The engine evaluates one event at a time and does not support correlation or threshold rules.
* **Offline EPSS snapshot:** The bundled snapshot holds EPSS scores for KEV entries, CVEs scoring 0.10 or higher and the sample CVEs. Run `patchgap intel refresh` for the full feed.
* **Controls are proposals:** Generated WAF rules and policies are starting points that need review for the target environment.
* **Local scope:** State is kept in a local workspace and the dashboard binds to `127.0.0.1` for single-user use.
