# PatchGap Results

Measured on December 27, 2026 on a Linux x86_64 machine (8 vCPUs) with Python 3.13.5.

## Test suite

`PATCHGAP_LIVE_TRIVY=1 pytest -v`: **84 / 84 passed** in 19.68 s.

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
| OSV-Scanner 2.8.1 | Verified live | Source scan |
| Gitleaks 8.30.1 | Verified live | Directory scan of a throwaway generated key; the secret value was not stored |
| Checkov 3.4.18 | Verified live | Directory scan of Dockerfile and Kubernetes manifests |
| Snyk CLI 1.1310.0 (`snyk test`) | Verified live | Signed in with `snyk auth` and no `SNYK_TOKEN`; 44 findings on a local npm sample project |
| Snyk Code | **Not run live** | The free Snyk organization returned SNYK-CODE-0005 (Snyk Code not enabled). Parsing is covered by sample SARIF output |
| Snyk container and REST API | Sample and stub only | Sample container output and a local stub API server. The REST API path requires `SNYK_TOKEN` |
| SARIF 2.1.0 | Sample import | Bundled SARIF samples |
| CISA KEV and EPSS | Verified live | `patchgap intel refresh` fetched KEV 2026.12.23 (1,867 CVEs) and 434,798 EPSS scores |
| Sigma, Splunk SPL, Sentinel KQL | Converted with pySigma | pySigma 2.5.0, pySigma-backend-splunk 3.3.0, pySigma-backend-kusto 0.4.5. Queries were not executed inside Splunk or Sentinel |
| Falco | Validated with Falco 0.45.2 | All 5 generated Falco rules passed `falco -V` |
| Jira | Export only | CSV import file |
| GitHub Issues | Export and stubbed push | The push path was tested against a local stub server only |
| Gemini assistant | Verified live | Full tool-calling answers in the CLI and dashboard with `gemini-3.5-flash-lite`. The demo video uses this model |
| Gemini Helium (`gemini-helium`, default) | Partially verified live | Returned valid tool calls, but repeated 503 overloads, timeouts and then the free-tier daily quota prevented a complete answer |
| OpenAI assistant (optional) | Mocked | Covered by a mocked tool-loop test |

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
