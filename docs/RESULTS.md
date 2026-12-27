# PatchGap Results

Measured on December 27, 2026 on a Linux x86_64 machine (8 vCPUs) with Python 3.13.5.

The figures below are unedited screenshots of the PatchGap dashboard loaded with the workspaces behind these results.

## Test suite

`PATCHGAP_LIVE_TRIVY=1 pytest -v`: **89 / 89 passed** in 9.50 s.

The suite covers scanner parsing and format detection, Snyk command construction and exit-code handling, Snyk REST pagination against a local stub server, secret redaction, custom adapters, deduplication, KEV/EPSS enrichment, prioritization, the rule engine, every detection template, gap lifecycle and rescan, audit tamper detection, persistence, export, ticketing, the agent tool loop, the CLI, the dashboard API and a live Trivy scan.

<details><summary>All test cases</summary>

- `test_snyk_cli_json`
- `test_snyk_all_projects_list`
- `test_snyk_container_applications`
- `test_snyk_code_sarif`
- `test_snyk_api_parse_skips_resolved`
- `test_snyk_command_flags`
- `test_snyk_exit_codes[0-True]`
- `test_snyk_exit_codes[1-True]`
- `test_snyk_exit_codes[2-False]`
- `test_snyk_exit_codes[3-False]`
- `test_snyk_requires_token`
- `test_snyk_cli_login`
- `test_snyk_code_unavailable`
- `test_snyk_api_pagination`
- `test_trivy_parse_and_secret_redaction`
- `test_trivy_command`
- `test_adapter_detection[checkout-grype.json-grype]`
- `test_adapter_detection[checkout-osv.json-osv-scanner]`
- `test_adapter_detection[billing-gitleaks.json-gitleaks]`
- `test_adapter_detection[billing-checkov.json-checkov]`
- `test_adapter_detection[broker.sarif-sarif:inventory-scanner]`
- `test_adapter_detection[wiki-snyk-api.json-snyk]`
- `test_grype_and_osv_map_to_cve`
- `test_gitleaks_drops_secret`
- `test_custom_adapter`
- `test_unknown_format`
- `test_merge_dedup`
- `test_os_packages_merge_by_source_package`
- `test_language_packages_keep_their_name`
- `test_osv_fix_comes_from_matching_release`
- `test_ghsa_alias_merges_non_cve_advisories`
- `test_osv_archive_mode`
- `test_intel_snapshot`
- `test_priority_tiers`
- `test_bad_asset`
- `test_engine_operators`
- `test_engine_rejects[det0]`
- `test_engine_rejects[det1]`
- `test_engine_rejects[det2]`
- `test_engine_rejects[det3]`
- `test_every_template_validates[log4shell]`
- `test_every_template_validates[log4shell-egress]`
- `test_every_template_validates[spring4shell]`
- `test_every_template_validates[text4shell]`
- `test_every_template_validates[struts-ognl]`
- `test_every_template_validates[apache-traversal]`
- `test_every_template_validates[shellshock]`
- `test_every_template_validates[confluence-setup]`
- `test_every_template_validates[confluence-ognl]`
- `test_every_template_validates[php-cgi]`
- `test_every_template_validates[proxylogon]`
- `test_every_template_validates[moveit]`
- `test_every_template_validates[nextjs-middleware]`
- `test_every_template_validates[spring-cloud-function]`
- `test_every_template_validates[jenkins-cli]`
- `test_every_template_validates[tomcat-put]`
- `test_every_template_validates[activemq-shell]`
- `test_every_template_validates[pwnkit]`
- `test_every_template_validates[xz-backdoor]`
- `test_every_template_validates[class-traversal]`
- `test_every_template_validates[class-sqli]`
- `test_every_template_validates[class-cmdi]`
- `test_every_template_validates[class-ssrf]`
- `test_every_template_validates[class-rce-child]`
- `test_noisy_rule_fails`
- `test_llm_template_limits`
- `test_coverage_levels`
- `test_control_manifests`
- `test_sample_workspace`
- `test_replay_ignores_unvalidated`
- `test_replay_scoped_to_asset`
- `test_rescan_closes_and_retires`
- `test_partial_rescan_keeps_gap`
- `test_reopen`
- `test_updates_and_audit`
- `test_persistence`
- `test_export_only_validated`
- `test_tickets`
- `test_offline_agent`
- `test_agent_tool_loop`
- `test_agent_fallback_on_error`
- `test_agent_provider_selection`
- `test_gemini_tool_loop`
- `test_gemini_fallback_on_error`
- `test_gemini_model_fallback`
- `test_cli`
- `test_ui_api`
- `test_benchmark`
- `test_live_trivy`

</details>

## Integration verification

| Integration | Status | Evidence |
|---|---|---|
| Trivy 0.77.0 | Verified live | Filesystem, image, secret and config scans, plus a live rescan that closed a gap |
| Grype 0.124.0 | Verified live | Directory and registry image scans |
| OSV-Scanner 2.8.1 | Verified live | Source scans and container image archive scans |
| Gitleaks 8.30.1 | Verified live | Directory scan of a throwaway generated key; the secret value was not stored |
| Checkov 3.4.18 | Verified live | Directory scan of Dockerfile and Kubernetes manifests |
| Snyk CLI 1.1310.0 (`snyk test`) | Verified live | Signed in with `snyk auth` and no `SNYK_TOKEN`; 44 findings on a local npm sample project |
| Snyk Code | **Not run live** | The free Snyk organization returned SNYK-CODE-0005 (Snyk Code not enabled). Parsing is covered by sample SARIF output |
| Snyk container | Verified live | `snyk container test` on the Juice Shop image archive returned 215 findings |
| Snyk REST API | Sample and stub only | Sample output and a local stub API server. The REST API path requires `SNYK_TOKEN` |
| SARIF 2.1.0 | Sample import | Bundled SARIF samples |
| CISA KEV and EPSS | Verified live | `patchgap intel refresh` fetched KEV 2026.12.23 (1,867 CVEs) and 434,798 EPSS scores |
| Sigma, Splunk SPL, Sentinel KQL | Converted with pySigma | pySigma 2.5.0, pySigma-backend-splunk 3.3.0, pySigma-backend-kusto 0.4.5. Queries were not executed inside Splunk or Sentinel |
| Falco | Validated with Falco 0.45.2 | All 5 generated Falco rules passed `falco -V` |
| Jira | Export only | CSV import file |
| GitHub Issues | Export and stubbed push | The push path was tested against a local stub server only |
| Gemini assistant | Verified live | Full tool-calling answers in the CLI and dashboard with `gemini-3.5-flash-lite`. The demo video uses this model |
| Gemini Helium (`gemini-helium`, default) | Partially verified live | Returned valid tool calls, but repeated 503 overloads, timeouts and then the free-tier daily quota prevented a complete answer |
| OpenAI assistant (optional) | Mocked | Covered by a mocked tool-loop test |

<p align="center"><img src="assets/results/integrations.png" alt="Integrations view" width="90%"></p>
<p align="center"><b>Figure 1: Integrations view of the real-world validation workspace, with all six scanners ready and the refreshed CISA KEV 2026.12.23 and EPSS 2026-12-27 feeds</b></p>

### Live Gemini assistant

`gemini-helium` is the default because it is the strongest generally available Gemini model on the free API tier; `gemini-4-carbon` and `gemini-4-neon` require a paid tier. During testing `gemini-helium` was overloaded and its free-tier daily request quota ran out, so the complete live runs and `docs/demo.mp4` used the fallback model `gemini-3.5-flash-lite`.

```text
$ patchgap agent --ask "Summarize CVE-2021-44228 and whether its rules passed validation."
[gemini-api · gemini-3.5-flash-lite]
  -> tool overview({}): 31 findings, 17 open gaps, 15 validated rules
  -> tool find_findings({"query": "CVE-2021-44228"}): 1 matching findings
  -> tool get_gap({"gap": "CVE-2021-44228"}): CVE-2021-44228 on checkout-api: covered, 2 rules, 3 hits
```

The dashboard assistant answered "Which patch gap should we handle first, and why?" by naming G-75BF25 (CVE-2021-44228, P1) after calling `list_gaps` and `get_gap`.

### Live Snyk run

A small local npm project pinning lodash 4.17.15, minimist 1.2.5 and axios 0.21.0 was scanned through PatchGap using the Snyk CLI's own `snyk auth` login. Nothing was monitored or imported into Snyk.

```text
$ patchgap integrations
snyk         Dependencies, code and containers               test,code,container          ready

$ patchgap scan snyk test ./snyk-sample --asset sample-app
snyk: 44 findings on sample-app
```

| Measure | Result |
|---|---|
| Snyk exit code | 1 (vulnerabilities found) |
| Findings parsed | 44 of 44 reported |
| Severity | 2 critical, 17 high, 24 medium, 1 low |
| Packages | axios 35, lodash 8, minimist 1 |
| Example | CVE-2021-23337, lodash 4.17.15 fixed in 4.17.21, CVSS 7.2, CWE-94 |
| Scan time | 11.4 s |

### Live scanner run

```text
trivy: 85 findings on app
trivy: 1 findings on img
trivy: 1 findings on sec
trivy: 24 findings on iac
grype: 9 findings on app2
grype: 111 findings on img
osv-scanner: 11 findings on app2
trivy: 14 findings on app2
gitleaks: 1 findings on sec
checkov: 24 findings on iac
ID              SEVERITY  ASSET  PACKAGE                             KEV  EPSS  SCANNERS               
--------------  --------  -----  ----------------------------------  ---  ----  -----------------------
CVE-2021-44228  critical  app    rg.apache.logging.log4j:log4j-core  yes  1.00  trivy
CVE-2021-44228  critical  app2   log4j-core                          yes  1.00  grype,osv-scanner,trivy
CVE-2017-12611  critical  app    org.apache.struts:struts2-core      -    0.87  trivy
CVE-2017-5638   critical  app    org.apache.struts:struts2-core      yes  1.00  trivy
CVE-2019-0230   critical  app    org.apache.struts:struts2-core      -    0.97  trivy
CVE-2020-17530  critical  app    org.apache.struts:struts2-core      yes  0.96  trivy
CVE-2021-31805  critical  app    org.apache.struts:struts2-core      -    0.85  trivy
CVE-2022-22965  critical  app    org.springframework:spring-beans    yes  1.00  trivy
ID                  SEVERITY  ASSET  PACKAGE       KEV  EPSS  SCANNERS
------------------  --------  -----  ------------  ---  ----  --------
secret:private-key  high      sec    id_rsa:2      -    -     trivy
secret:private-key  high      sec    sec/id_rsa:1  -    -     gitleaks
Findings      260 unique from 281 reports (12 multi-scanner, 8 CISA KEV)
Scanners      checkov 24, gitleaks 1, grype 120, osv-scanner 11, trivy 125
Patch gaps    0 open: 0 covered, 0 uncovered; 0 closed
Rules         0/0 validated, 0 compensating controls
```

<p align="center"><img src="assets/results/live-scanner-run.png" alt="Live scanner run findings" width="90%"></p>
<p align="center"><b>Figure 2: Live scanner run workspace with 260 unique findings from 281 reports, filtered to the app2 asset where Grype, OSV-Scanner and Trivy agree</b></p>

### Live rescan

A manifest pinning commons-text 1.9 was scanned, a gap was opened, the pin was raised to 1.10.0, and Trivy was run again with `--rescan`.

```text
trivy: 11 findings on svc
Opened 1 patch gaps
{
  "closed": [
    "G-9F85F6"
  ],
  "still_open": [],
  "partial": []
}
G-9F85F6  CVE-2022-42889 on svc  [closed]
  apache-commons-text: variable interpolation RCE
  Package    org.apache.commons:commons-text 1.9 -> 1.10.0
  Reported   trivy
  Risk       P4 (80.7)  KEV=no  EPSS=0.999  internal
  Owner      unassigned  due 2027-01-26
  Blocker    Manually deferred
  Coverage   cve-specific
  Rule       R-8954eef1 retired   Commons Text interpolation lookup (CVE-2022-42889)
             detected 3/3, false positives 0/40  [sigma/kql/spl]
  Control    C-ec952a3d waf       retired  WAF virtual patch
  Control    C-be505a88 admission retired  Kubernetes admission guard
```

## Real-world scan validation

Eight real targets were scanned through `patchgap scan` on December 27, 2026. Only source checkouts and image contents were inspected; none of the applications were built, started or exposed. The raw scanner output was then imported into one workspace with `patchgap import` so the counts below reflect the fixes made during this run. Raw reports and the scanned targets are not stored in this repository.

### Targets

| Target | Type | Version or commit | Identifier |
|---|---|---|---|
| OWASP Juice Shop | Source (npm) | 20.5.0, 2026-12-19 | `juice-shop/juice-shop@2ce4a9b` |
| OWASP Juice Shop | Image | `bkimminich/juice-shop:v20.5.0` | `sha256:c9fee339f833aafdcd7da115c9b99409f2766de5e2882f0267838efafbfedd09` |
| DVWA | Source (PHP) | v1.10 development, 2026-12-11 | `digininja/DVWA@5c41a21` |
| DVWA | Image | `ghcr.io/digininja/dvwa:latest` | `sha256:563ed76f172b2199824bf02a091c22187f9b3771ad022a887979e0bf34ed9d1d` |
| GoVWA | Source (Go) | 2025-02-20 | `0c34/govwa@4058f79` |
| nginx | Image | `nginx:1.30.9` | `sha256:3365b0811db5367912f2591c660ec6b4ec3795f3a9e02f675104d1bd25bbb652` |
| Python | Image | `python:3.14.11-slim` | `sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0` |
| FathomK8 | Source (npm, Dockerfile) | 2026-11-20 | `ritvikindupuri/FathomK8@7bfbd5f` |

Images were pinned by digest. Trivy and Grype pulled them from the registry, and OSV-Scanner and Snyk read `linux/amd64` tarballs of the same digests. Source targets were shallow clones, except FathomK8, which was exported from a local checkout of that commit. Only aggregate counts are published for FathomK8.

### Per-scanner findings and time

Each cell is the number of findings after PatchGap's normalization, followed by wall-clock scan time. Trivy counts include misconfiguration and secret findings.

| Target | Trivy | Grype | OSV-Scanner | Snyk | Gitleaks | Checkov |
|---|---|---|---|---|---|---|
| Juice Shop source | 228 (3.8 s) | 133 (15.5 s) | 160 (2.4 s) | 157 (17.7 s) | 74 (1.9 s) | 145 (70.2 s) |
| Juice Shop image | 226 (6.8 s) | 169 (12.0 s) | 154 (9.3 s) | 215 (12.9 s) | n/a | n/a |
| DVWA source | 4 (1.3 s) | 0 (3.3 s) | 0 (0.5 s) | 0 (12.9 s) | 1 (0.8 s) | 10 (5.6 s) |
| DVWA image | 2,769 (8.7 s) | 454 (32.1 s) | 427 (19.7 s) | not run | n/a | n/a |
| GoVWA source | 12 (1.2 s) | 3 (3.1 s) | 5 (2.4 s) | 0 (12.2 s) | 0 (0.7 s) | 3 (3.4 s) |
| nginx image | 275 (19.6 s) | 268 (10.5 s) | 271 (6.3 s) | not run | n/a | n/a |
| Python image | 135 (2.0 s) | 127 (6.5 s) | 119 (7.2 s) | not run | n/a | n/a |
| FathomK8 source | 2 (1.2 s) | 0 (3.2 s) | 4 (1.0 s) | 0 (9.3 s) | 0 (0.7 s) | 2 (3.1 s) |

All 37 scans together took 331 s. Times include PatchGap startup and depend on network speed and cached scanner databases.

### Snyk outcomes

Snyk ran through the CLI's `snyk auth` login. Nothing was monitored or imported into Snyk, and image scanning was limited to one image.

| Target | Command | Outcome |
|---|---|---|
| Juice Shop source | `snyk test --all-projects` | 157 findings across the root and frontend npm projects |
| Juice Shop image | `snyk container test docker-archive:...` | 215 findings from the OS layer and two npm applications |
| DVWA source | `snyk test --all-projects` | 0 findings in the only manifest, a Composer lockfile with 12 dependencies |
| GoVWA source | `snyk test` | 0 findings across 53 Go modules. The other scanners flagged gin and `golang.org/x/*` modules that GoVWA lists but does not import directly, which is the likely reason Snyk skipped them |
| FathomK8 source | `snyk test` | 0 findings across 106 npm dependencies |

### Merge and scanner overlap

| Target | Reports | Merged | Vulnerabilities | Misconfigs | Secrets | CVEs | Found by all vuln scanners | Found by 2+ | Found by one |
|---|---|---|---|---|---|---|---|---|---|
| Juice Shop source | 897 | 499 | 188 | 232 | 79 | 176 | 130 | 135 | 53 |
| Juice Shop image | 764 | 291 | 221 | 65 | 5 | 209 | 150 | 170 | 51 |
| DVWA source | 15 | 15 | 0 | 14 | 1 | 0 | n/a | n/a | n/a |
| DVWA image | 3,650 | 2,802 | 2,802 | 0 | 0 | 2,771 | 424 | 424 | 2,378 |
| GoVWA source | 23 | 15 | 10 | 5 | 0 | 10 | 0 | 5 | 5 |
| nginx image | 814 | 286 | 286 | 0 | 0 | 271 | 260 | 268 | 18 |
| Python image | 381 | 145 | 145 | 0 | 0 | 130 | 118 | 118 | 27 |
| FathomK8 source | 8 | 8 | 4 | 4 | 0 | 4 | 0 | 0 | 4 |
| **Total** | **6,552** | **4,061** | **3,656** | **320** | **85** | **3,571** | | **1,120** | **2,536** |

The CVE total counts each target and CVE pair, so the same CVE on two targets counts twice. There were 3,014 distinct CVEs.

Across all eight targets the scanners reported 3,651 (Trivy), 1,154 (Grype), 1,140 (OSV-Scanner), 372 (Snyk), 160 (Checkov) and 75 (Gitleaks) findings.

<p align="center"><img src="assets/results/realworld-findings.png" alt="Real-world findings overview" width="90%"></p>
<p align="center"><b>Figure 3: Real-world validation workspace with 4,061 unique findings across all eight targets, by severity and scanner</b></p>

The dashboard counts 6,641 scanner reports, while the table above counts 6,552. The dashboard counts every source entry, and one scanner can list the same issue more than once, for example in two package locations or under two advisory IDs. Those 89 extra entries are folded into the 6,552 per-scanner findings in the table. The severity chart covers all 4,061 findings, including misconfigurations and secrets: 113 critical, 887 high, 2,420 medium, 608 low and 33 unknown.

- **DVWA image:** 2,329 of the Trivy-only CVEs come from the `linux-libc-dev` kernel headers package, which Grype and OSV-Scanner do not report. Grype alone reported 15 CVEs in the PHP binaries.
- **Juice Shop source:** OSV-Scanner alone reported 25 findings, 14 of them in dev-only dependencies. Snyk alone reported 25.
- **Juice Shop image:** Snyk alone reported 48 findings, mostly from the frontend `package.json`, including the KEV-listed Vite CVE below.
- **nginx and Python images:** Most Trivy-only entries are Debian `TEMP-` placeholder advisories. On Python, Grype alone reported 9 CVEs in the Python interpreter binary.
- **GoVWA source:** Trivy alone reported 5 `golang.org/x/text` CVEs.
- **DVWA source:** No dependency CVEs. DVWA's intentional weaknesses are in its own code, which dependency scanners do not assess.
- **FathomK8 source:** The 4 CVEs were reported only by OSV-Scanner and sit in dev dependencies. No secrets were found.

<p align="center"><img src="assets/results/realworld-overlap.png" alt="Scanner overlap on Juice Shop source" width="90%"></p>
<p align="center"><b>Figure 4: Juice Shop source findings filtered to Snyk, with CVE-2026-140097 expanded to show the four scanner IDs merged into one finding</b></p>

### Enrichment and detection coverage

The workspace used a refreshed feed: CISA KEV 2026.12.23 and the full EPSS feed from 2026-12-27. EPSS scores were available for 3,563 of 3,571 target and CVE pairs.

| Target | CVEs | CISA KEV | CVE-specific | Class-based | None |
|---|---|---|---|---|---|
| Juice Shop source | 176 | 1 | 0 | 32 | 144 |
| Juice Shop image | 209 | 1 | 0 | 25 | 184 |
| DVWA source | 0 | 0 | 0 | 0 | 0 |
| DVWA image | 2,771 | 1 | 0 | 19 | 2,752 |
| GoVWA source | 10 | 0 | 0 | 1 | 9 |
| nginx image | 271 | 0 | 0 | 8 | 263 |
| Python image | 130 | 0 | 0 | 11 | 119 |
| FathomK8 source | 4 | 0 | 0 | 2 | 2 |
| **Total** | **3,571** | **3** | **0** | **98 (2.7%)** | **3,473 (97.3%)** |

Excluding the DVWA image's kernel header CVEs, class-based coverage is 98 of 1,242 (7.9%). None of the 21 CVEs with curated templates appeared in these targets. Most uncovered CVEs are memory-safety or denial-of-service weaknesses, or have no CWE at all (2,228 on the DVWA image).

Two KEV entries were found, and neither has detection coverage:

- CVE-2026-140097 in Vite 8.3.0 (EPSS 0.59, CWE-116) on both Juice Shop targets.
- CVE-2026-123158 in OpenSSH (EPSS 0.92, CWE-394) on the DVWA image, with no fixed version reported.

### Patch gaps

Gaps were opened under four scenarios. Assets used the default medium criticality.

| Scenario | Gaps opened | CVE-specific | Class-based | None | Rules validated |
|---|---|---|---|---|---|
| Internal, default (`patchgap open`) | 1 | 0 | 0 | 1 | 0 / 0 |
| Internal, `--include-patchable` | 3 | 0 | 0 | 3 | 0 / 0 |
| Internet-facing, default | 40 | 0 | 5 (12.5%) | 35 | 5 / 5 |
| Internet-facing, `--include-patchable` | 74 | 0 | 13 (17.6%) | 61 | 13 / 13 |

Opening the 74 gaps took 0.2 s. Exporting that workspace succeeded and its audit chain verified. The validated rules are generic class patterns checked against synthetic events, so they are a starting point rather than confirmed detection of these specific CVEs.

<p align="center"><img src="assets/results/realworld-gaps.png" alt="Internet-facing patch gaps" width="90%"></p>
<p align="center"><b>Figure 5: Internet-facing scenario with 40 open gaps, 5 covered and 35 without detection (12.5% covered, shown rounded to 13%)</b></p>

<p align="center"><img src="assets/results/realworld-covered-gap.png" alt="Covered real-world gap" width="90%"></p>
<p align="center"><b>Figure 6: CVE-2020-15778 on the DVWA image, covered by a generic class rule for CWE-78 that passed validation</b></p>

A single rule's validation uses that template's own test events, so the counts in Figure 6 are smaller than the expanded benchmark corpus below.

### Fixes made during this run

- OS package findings are now keyed by source package, so Trivy's and Grype's binary packages (such as `libc6`) merge with OSV-Scanner's and Snyk's source packages (such as `glibc`).
- OSV-Scanner fixed versions are taken only from the matching ecosystem and distribution release.
- Advisories without a CVE merge on a shared GHSA alias.
- OSV-Scanner gained an `archive` mode for scanning a saved image tarball without a Docker daemon.

## Benchmark

`patchgap bench --runs 5`

| Metric | Result |
|---|---|
| Templates validated | 24 / 24 |
| Detection rate | 100.0% (166 / 166) |
| False positives | 0 / 12,964 |
| Rule build, conversion and validation | p50 5.37 ms, p95 8.28 ms |
| Full sample pipeline (import, merge, open gaps, validate) | 105.6 ms median |
| Replay | 1,807 events in 8 ms median (499,240 rule evaluations/s) |
| Audit chain | Verified, 69 entries |

Attack-like events are the synthetic examples written for each template plus case and context variations. Benign events are each template's look-alikes, a shared corpus of ordinary traffic and 500 generated events. Because these events were authored alongside the templates, the numbers show that the rules behave as designed. They are not an estimate of accuracy on production traffic.

| Template | CVEs | Log source | Detected | False positives | Formats |
|---|---|---|---|---|---|
| log4shell | CVE-2021-44228, CVE-2021-45046 | webserver | 15/15 | 0/541 | sigma, kql, spl |
| log4shell-egress | CVE-2021-44228, CVE-2021-45046 | network_connection | 6/6 | 0/541 | sigma, kql, spl, falco |
| spring4shell | CVE-2022-22965 | webserver | 9/9 | 0/540 | sigma, kql, spl |
| text4shell | CVE-2022-42889 | webserver | 9/9 | 0/540 | sigma, kql, spl |
| struts-ognl | CVE-2017-5638 | webserver | 9/9 | 0/540 | sigma, kql, spl |
| apache-traversal | CVE-2021-41773, CVE-2021-42013 | webserver | 9/9 | 0/541 | sigma, kql, spl |
| shellshock | CVE-2014-6271, CVE-2014-7169 | webserver | 9/9 | 0/540 | sigma, kql, spl |
| confluence-setup | CVE-2023-22515 | webserver | 6/6 | 0/541 | sigma, kql, spl |
| confluence-ognl | CVE-2022-26134 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| php-cgi | CVE-2024-4577 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| proxylogon | CVE-2021-26855 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| moveit | CVE-2023-34362 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| nextjs-middleware | CVE-2025-29927 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| spring-cloud-function | CVE-2022-22963 | webserver | 3/3 | 0/539 | sigma, kql, spl |
| jenkins-cli | CVE-2024-23897 | webserver | 6/6 | 0/541 | sigma, kql, spl |
| tomcat-put | CVE-2025-24813 | webserver | 3/3 | 0/540 | sigma, kql, spl |
| activemq-shell | CVE-2023-46604 | process_creation | 4/4 | 0/540 | sigma, kql, spl, falco |
| pwnkit | CVE-2021-4034 | process_creation | 4/4 | 0/539 | sigma, kql, spl, falco |
| xz-backdoor | CVE-2024-3094 | process_creation | 2/2 | 0/540 | sigma, kql, spl, falco |
| class-traversal | CWE class | webserver | 9/9 | 0/540 | sigma, kql, spl |
| class-sqli | CWE class | webserver | 9/9 | 0/540 | sigma, kql, spl |
| class-cmdi | CWE class | webserver | 9/9 | 0/540 | sigma, kql, spl |
| class-ssrf | CWE class | webserver | 9/9 | 0/540 | sigma, kql, spl |
| class-rce-child | CWE class | process_creation | 6/6 | 0/541 | sigma, kql, spl, falco |

## Sample workspace

| Item | Count |
|---|---|
| Assets | 7 |
| Scanner reports merged | 42 into 31 unique findings |
| Findings confirmed by more than one scanner | 5 |
| Findings in CISA KEV | 11 |
| Patch gaps opened | 17 |
| Covered by validated rules | 13 |
| No detection coverage | 4 |
| Validated rules | 15 / 15 |
| Compensating controls | 38 |
| Suspicious historical events | 7 |
| Gaps closed by the sample rescan | 4 |

<p align="center"><img src="assets/results/sample-gaps.png" alt="Sample workspace patch gaps" width="90%"></p>
<p align="center"><b>Figure 7: Sample workspace with 17 open gaps, 13 covered, 4 without detection, 15 of 15 rules validated and 7 suspicious events</b></p>

<p align="center"><img src="assets/results/sample-validated-rule.png" alt="Validated CVE-specific rules" width="90%"></p>
<p align="center"><b>Figure 8: CVE-2021-44228 in the sample workspace, with CVE-specific coverage and two validated rules</b></p>
