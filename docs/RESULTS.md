# PatchGap Results Report

This report documents how PatchGap was tested and what the results show. Scanner integration measurements were taken on December 27, 2026 on a Linux x86_64 machine with 8 vCPUs and Python 3.13.5. Detection coverage, the test suite and the benchmark were remeasured the same day on a Linux x86_64 machine with 4 vCPUs and Python 3.12.3 after the coverage and Gemini-default changes. The screenshots are unedited captures of the PatchGap dashboard loaded with the workspaces behind these results.

## Executive summary

- **Scanner merging works on real software.** Eight real targets produced 6,552 scanner findings, which PatchGap merged into 4,061 unique findings. 1,120 of those were confirmed by more than one scanner.
- **Detection coverage on real software is still low, but higher than before.** 159 of 3,571 CVEs (4.5%) received detection coverage, up from 98 (2.7%). Two of those were CVE-specific rules for the Vite KEV entry. The remaining 95.5% had no detection coverage.
- **Prioritization narrows the list sharply.** With the default internal-asset settings, only 1 patch gap was opened. Treating every target as internet-facing raised that to 40, of which 10 were covered.
- **The built-in rules behave as designed on synthetic data.** All 50 detection templates passed the benchmark, catching 358 of 358 synthetic attack-like events with 0 false positives across 27,006 benign checks. This is a correctness check, not a measure of real-world accuracy.
- **The main integrations were exercised live.** Trivy, Grype, OSV-Scanner, Gitleaks, Checkov and Snyk (dependency and container scans) all ran against real inputs.
- **The automated test suite passes.** 136 of 136 tests passed.

## Contents

1. [Key terms](#key-terms)
2. [Real-world scan validation](#real-world-scan-validation)
3. [Detection benchmark](#detection-benchmark)
4. [Integration verification](#integration-verification)
5. [Sample workspace](#sample-workspace)
6. [Conclusions and limitations](#conclusions-and-limitations)
7. [Appendix A: Automated test suite](#appendix-a-automated-test-suite)
8. [Appendix B: CLI output](#appendix-b-cli-output)

## Key terms

| Term | Meaning |
|---|---|
| CVE | A public identifier for a known vulnerability, such as CVE-2021-44228. |
| CWE | A category describing the type of weakness behind a vulnerability, such as CWE-78 for OS command injection. |
| CISA KEV | The U.S. Cybersecurity and Infrastructure Security Agency's Known Exploited Vulnerabilities catalog. Entries have evidence of exploitation in the wild. |
| EPSS | The Exploit Prediction Scoring System, which estimates the probability (0 to 1) that a CVE will be exploited in the next 30 days. |
| Merged finding | One issue on one asset after duplicate reports from different scanners have been combined. Each scanner that reported it is kept as a source. |
| Patch gap | A serious vulnerability that cannot be patched right away, tracked with an owner, a deadline and temporary protection. |
| CVE-specific coverage | A detection rule written for that particular CVE. This is the highest-confidence option. |
| Class-based coverage | A generic detection rule for the vulnerability's weakness type. It is lower confidence and may not fit the specific CVE. |
| No coverage | PatchGap has no suitable rule and deliberately does not invent one. |
| Compensating control | A proposed temporary safeguard, such as a web application firewall rule, used while a patch is pending. |

## Real-world scan validation

Small test fixtures show that parsers work, but not how the tool handles the volume and disagreement of real scanner output. This section runs PatchGap against eight real targets: well-known vulnerable applications, two current mainstream container images and one of the author's own repositories.

Only source checkouts and image contents were inspected. None of the applications were built, started or exposed. Each scan ran through `patchgap scan`, and the raw scanner output was then imported into one workspace with `patchgap import`, so the counts reflect the fixes made during this run. Raw reports and the scanned targets are not stored in this repository.

### Targets

The mix covers npm, PHP and Go source code, Linux container images and ordinary production base images. Each target is pinned to a commit or image digest so the inputs can be identified later.

| Target | Type | Version | Pinned identifier |
|---|---|---|---|
| OWASP Juice Shop | npm source | 20.5.0 (2026-12-19) | `juice-shop/juice-shop@2ce4a9b` |
| OWASP Juice Shop | Container image | `bkimminich/juice-shop:v20.5.0` | `sha256:c9fee339f833…` |
| DVWA | PHP source | v1.10 development (2026-12-11) | `digininja/DVWA@5c41a21` |
| DVWA | Container image | `ghcr.io/digininja/dvwa:latest` | `sha256:563ed76f172b…` |
| GoVWA | Go source | 2025-02-20 | `0c34/govwa@4058f79` |
| nginx | Container image | `nginx:1.30.9` | `sha256:3365b0811db5…` |
| Python | Container image | `python:3.14.11-slim` | `sha256:6d1ef73b35eb…` |
| FathomK8 | npm source with Dockerfile | 2026-11-20 | `ritvikindupuri/FathomK8@7bfbd5f` |

<details>
<summary>Full image digests</summary>

| Image | Digest |
|---|---|
| `bkimminich/juice-shop:v20.5.0` | `sha256:c9fee339f833aafdcd7da115c9b99409f2766de5e2882f0267838efafbfedd09` |
| `ghcr.io/digininja/dvwa:latest` | `sha256:563ed76f172b2199824bf02a091c22187f9b3771ad022a887979e0bf34ed9d1d` |
| `nginx:1.30.9` | `sha256:3365b0811db5367912f2591c660ec6b4ec3795f3a9e02f675104d1bd25bbb652` |
| `python:3.14.11-slim` | `sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0` |

</details>

Trivy and Grype pulled the images from their registries by digest. OSV-Scanner and Snyk read `linux/amd64` tarballs of those same digests. Source targets were shallow clones, except FathomK8, which was exported from a local checkout of that commit. Only aggregate counts are published for FathomK8.

### Findings per scanner

Each target was scanned with every applicable scanner. Gitleaks and Checkov were used on source code only, and Snyk was limited to one image to keep usage on a free account modest. Counts are the findings PatchGap kept from each scanner. Trivy's counts include misconfiguration and secret findings.

| Target | Trivy | Grype | OSV-Scanner | Snyk | Gitleaks | Checkov |
|---|---:|---:|---:|---:|---:|---:|
| Juice Shop source | 228 | 133 | 160 | 157 | 74 | 145 |
| Juice Shop image | 226 | 169 | 154 | 215 | n/a | n/a |
| DVWA source | 4 | 0 | 0 | 0 | 1 | 10 |
| DVWA image | 2,769 | 454 | 427 | not run | n/a | n/a |
| GoVWA source | 12 | 3 | 5 | 0 | 0 | 3 |
| nginx image | 275 | 268 | 271 | not run | n/a | n/a |
| Python image | 135 | 127 | 119 | not run | n/a | n/a |
| FathomK8 source | 2 | 0 | 4 | 0 | 0 | 2 |
| **Total** | **3,651** | **1,154** | **1,140** | **372** | **75** | **160** |

Scanners looking at the same target often report noticeably different totals. On the nginx image the three scanners land within a few findings of each other, while on the DVWA image Trivy reports about six times as many as Grype. Even the current nginx and Python images carry hundreds of reported vulnerabilities. For a security team, raw counts from a single scanner are a poor measure of risk on their own, and combining scanners without deduplication would inflate them further.

### Scan time

Wall-clock time was recorded for each scan to check that PatchGap is practical to run on full-sized projects.

| Target | Trivy | Grype | OSV-Scanner | Snyk | Gitleaks | Checkov |
|---|---:|---:|---:|---:|---:|---:|
| Juice Shop source | 3.8 s | 15.5 s | 2.4 s | 17.7 s | 1.9 s | 70.2 s |
| Juice Shop image | 6.8 s | 12.0 s | 9.3 s | 12.9 s | n/a | n/a |
| DVWA source | 1.3 s | 3.3 s | 0.5 s | 12.9 s | 0.8 s | 5.6 s |
| DVWA image | 8.7 s | 32.1 s | 19.7 s | not run | n/a | n/a |
| GoVWA source | 1.2 s | 3.1 s | 2.4 s | 12.2 s | 0.7 s | 3.4 s |
| nginx image | 19.6 s | 10.5 s | 6.3 s | not run | n/a | n/a |
| Python image | 2.0 s | 6.5 s | 7.2 s | not run | n/a | n/a |
| FathomK8 source | 1.2 s | 3.2 s | 1.0 s | 9.3 s | 0.7 s | 3.1 s |

The 37 scans took 331 s in total, and the slowest single scan was Checkov on Juice Shop at 70.2 s. These times include PatchGap startup and vary with network speed and whether scanner databases are already cached, so they are indicative rather than a benchmark of the scanners themselves.

### Snyk results

Snyk was run through the Snyk CLI's `snyk auth` login to confirm it works on real projects beyond the earlier small sample. Nothing was monitored or imported into Snyk.

| Target | Command | Findings | Notes |
|---|---|---:|---|
| Juice Shop source | `snyk test --all-projects` | 157 | Root and frontend npm projects |
| Juice Shop image | `snyk container test docker-archive:…` | 215 | OS layer and two npm applications |
| DVWA source | `snyk test --all-projects` | 0 | Only manifest was a Composer lockfile with 12 dependencies |
| GoVWA source | `snyk test` | 0 | 53 Go modules inspected |
| FathomK8 source | `snyk test` | 0 | 106 npm dependencies inspected |

All five Snyk runs completed and were parsed. On GoVWA, the other scanners flagged gin and `golang.org/x/*` modules that the project lists but does not import directly, which is the likely reason Snyk reported nothing. A zero from one scanner therefore does not guarantee that every other scanner agrees.

### Merged findings

PatchGap combines reports of the same issue on the same asset into one merged finding. This table shows how much that reduced the volume and what kinds of issues remained.

| Target | Scanner findings | Merged | Vulnerabilities | Misconfigurations | Secrets | CVEs |
|---|---:|---:|---:|---:|---:|---:|
| Juice Shop source | 897 | 499 | 188 | 232 | 79 | 176 |
| Juice Shop image | 764 | 291 | 221 | 65 | 5 | 209 |
| DVWA source | 15 | 15 | 0 | 14 | 1 | 0 |
| DVWA image | 3,650 | 2,802 | 2,802 | 0 | 0 | 2,771 |
| GoVWA source | 23 | 15 | 10 | 5 | 0 | 10 |
| nginx image | 814 | 286 | 286 | 0 | 0 | 271 |
| Python image | 381 | 145 | 145 | 0 | 0 | 130 |
| FathomK8 source | 8 | 8 | 4 | 4 | 0 | 4 |
| **Total** | **6,552** | **4,061** | **3,656** | **320** | **85** | **3,571** |

Merging removed 2,491 duplicate entries, about 38% of the input. The CVE column counts each target and CVE pair, so a CVE present on two targets is counted twice; there were 3,014 distinct CVEs. Vulnerability counts are slightly higher than CVE counts because some advisories have no CVE ID and a few CVEs affect more than one package on the same target.

<p align="center"><img src="assets/results/realworld-findings.png" alt="Real-world findings overview" width="90%"></p>
<p align="center"><b>Figure 1: Real-world findings overview</b></p>

The Findings view shows the combined real-world workspace. The severity chart breaks the 4,061 merged findings into 113 critical, 887 high, 2,420 medium, 608 low and 33 unknown (labeled Other), and includes misconfigurations and secrets. The scanner chart matches the totals in the per-scanner table. The list is ordered by risk, so the three KEV-listed findings appear first, each with the scanners that reported it.

The header says these findings were merged from 6,641 scanner reports, 89 more than the 6,552 in the table. The dashboard counts every source entry, and a single scanner sometimes lists the same issue twice, for example in two package locations or under two advisory IDs. The table counts each scanner once per finding. Both views end at the same 4,061 merged findings.

### Scanner overlap

This comparison shows how often the vulnerability scanners (Trivy, Grype, OSV-Scanner and, where used, Snyk) agreed on the same merged vulnerability.

| Target | Vulnerabilities | All scanners | Two or more | Only one |
|---|---:|---:|---:|---:|
| Juice Shop source | 188 | 130 | 135 | 53 |
| Juice Shop image | 221 | 150 | 170 | 51 |
| DVWA source | 0 | n/a | n/a | n/a |
| DVWA image | 2,802 | 424 | 424 | 2,378 |
| GoVWA source | 10 | 0 | 5 | 5 |
| nginx image | 286 | 260 | 268 | 18 |
| Python image | 145 | 118 | 118 | 27 |
| FathomK8 source | 4 | 0 | 0 | 4 |
| **Total** | **3,656** | **1,082** | **1,120** | **2,536** |

Most of the single-scanner findings come from one cause on the DVWA image. The main differences were:

- **DVWA image:** 2,329 of the Trivy-only CVEs come from the `linux-libc-dev` kernel headers package, which Grype and OSV-Scanner do not report. Grype alone reported 15 CVEs in the PHP binaries.
- **Juice Shop source:** OSV-Scanner alone reported 25 findings, 14 of them in dev-only dependencies. Snyk alone reported 25.
- **Juice Shop image:** Snyk alone reported 48 findings, mostly from the frontend `package.json`, including the KEV-listed Vite CVE described below.
- **nginx and Python images:** Most Trivy-only entries are Debian `TEMP-` placeholder advisories. On Python, Grype alone reported 9 CVEs in the Python interpreter binary.
- **GoVWA source:** Trivy alone reported 5 `golang.org/x/text` CVEs.
- **DVWA source:** No dependency CVEs were found. DVWA's intentional weaknesses are in its own code, which dependency scanners do not assess.
- **FathomK8 source:** The 4 CVEs were reported only by OSV-Scanner and sit in dev dependencies. No secrets were found.

For a security team, agreement between scanners is a useful confidence signal, and a finding from only one scanner is worth a closer look. It may be a genuine blind spot in the others, or a difference in what each scanner considers in scope.

<p align="center"><img src="assets/results/realworld-overlap.png" alt="Scanner overlap on Juice Shop source" width="90%"></p>
<p align="center"><b>Figure 2: Scanner overlap on Juice Shop source</b></p>

The findings list is filtered to Snyk and the Juice Shop source target. The expanded row for CVE-2026-140097 shows that Grype, OSV-Scanner, Snyk and Trivy each reported it under their own advisory ID, and PatchGap kept all four IDs on one finding. The charts at the top continue to show the whole workspace while the filter applies only to the list.

### Threat intelligence and detection coverage

Every CVE was checked against CISA KEV and EPSS, and then against PatchGap's detection templates. This measures how much of a real vulnerability backlog PatchGap can offer detection for. The workspace used a refreshed feed: CISA KEV 2026.12.23 and the full EPSS feed from 2026-12-27. EPSS scores were available for 3,563 of the 3,571 target and CVE pairs.

| Target | CVEs | CISA KEV | CVE-specific | Class-based | No coverage |
|---|---:|---:|---:|---:|---:|
| Juice Shop source | 176 | 1 | 1 | 57 | 118 |
| Juice Shop image | 209 | 1 | 1 | 49 | 159 |
| DVWA source | 0 | 0 | 0 | 0 | 0 |
| DVWA image | 2,771 | 1 | 0 | 24 | 2,747 |
| GoVWA source | 10 | 0 | 0 | 1 | 9 |
| nginx image | 271 | 0 | 0 | 10 | 261 |
| Python image | 130 | 0 | 0 | 12 | 118 |
| FathomK8 source | 4 | 0 | 0 | 4 | 0 |
| **Total** | **3,571** | **3** | **2** | **157 (4.4%)** | **3,412 (95.5%)** |

Coverage rose from 98 of 3,571 CVEs (2.7%) to 159 of 3,571 (4.5%): 2 CVE-specific and 157 class-based. Excluding the DVWA image's kernel header CVEs, coverage is 159 of 1,242 (12.8%), up from 98 of 1,242 (7.9%). Most remaining uncovered CVEs are memory-safety or denial-of-service weaknesses, or have no CWE recorded at all (2,228 on the DVWA image).

Two distinct KEV entries were found:

- **CVE-2026-140097** in Vite 8.3.0 (EPSS 0.59, CWE-116) on both Juice Shop targets. This now has a CVE-specific template that looks for injection characters in the `__vite-browser-external:` and `__vite-optional-peer-dep:` virtual-module URLs.
- **CVE-2026-123158** in OpenSSH (EPSS 0.92, CWE-394) on the DVWA image, with no fixed version reported. PatchGap still reports no detection: the dependable signature is a correlated sshd authentication sequence for a passwordless account, which the current single-event web, process and network rules cannot observe.

The practical takeaway is that PatchGap's detection library still covers only a minority of a real vulnerability backlog. A team should treat its detection output as a supplement for the cases it can observe, and rely on patching or other controls for the rest.

### Patch gaps

PatchGap opens a patch gap only for vulnerabilities it rates as serious. By default that means a KEV entry, or a high-risk combination of severity, EPSS and asset exposure, where no fix is available or a blocker is recorded. The `--include-patchable` option also opens gaps for serious vulnerabilities that already have a fix. Four scenarios were run, all with the default medium asset criticality.

| Scenario | Gaps opened | CVE-specific | Class-based | No coverage | Rules validated |
|---|---:|---:|---:|---:|---:|
| Internal, default | 1 | 0 | 0 | 1 | 0 / 0 |
| Internal, `--include-patchable` | 3 | 2 | 0 | 1 | 2 / 2 |
| Internet-facing, default | 40 | 0 | 10 (25.0%) | 30 | 10 / 10 |
| Internet-facing, `--include-patchable` | 74 | 2 | 22 | 50 | 24 / 24 |

Prioritization reduced thousands of findings to between 1 and 74 gaps, depending on how exposed the assets are assumed to be. That makes accurate asset inventory important, because marking an asset as internet-facing changes what gets tracked. Coverage among the gaps remains limited. Most covered gaps still rely on a generic class-based rule; the two CVE-specific covered gaps are the Vite KEV findings.

Opening the 74 gaps took 0.4 s. Exporting that workspace succeeded and its audit chain verified.

<p align="center"><img src="assets/results/realworld-gaps.png" alt="Patch gaps in the internet-facing scenario" width="90%"></p>
<p align="center"><b>Figure 3: Patch gaps in the internet-facing scenario</b></p>

The Patch gaps view is from the original validation run: 40 open gaps, 5 covered and 35 with no detection, with 5 of 5 rules validated. After the coverage changes the same scenario has 10 covered gaps (25.0%). The only P1 gap is the KEV-listed OpenSSH vulnerability on the DVWA image, which still has no detection. The "Across 8 assets" label counts every asset in the workspace, including those with no gaps.

<p align="center"><img src="assets/results/realworld-covered-gap.png" alt="A gap with class-based coverage" width="90%"></p>
<p align="center"><b>Figure 4: A gap with class-based coverage</b></p>

CVE-2020-15778 in OpenSSH on the DVWA image is one of the five covered gaps. The details panel lists its coverage as "Generic class", and the note under the rule explains that a generic command injection pattern was used for CWE-78. The rule caught 3 of 3 attack-like events with 0 false positives in 40 benign events. These counts are smaller than in the benchmark because validating a single rule uses only that template's own test events. Passing this check does not show that the generic web-request pattern would catch exploitation of this particular OpenSSH flaw.

### Fixes made during this run

Real scanner output exposed several issues that the small fixtures had not. Each was fixed and covered by a new test:

- OS package findings are now keyed by source package, so Trivy's and Grype's binary packages (such as `libc6`) merge with OSV-Scanner's and Snyk's source packages (such as `glibc`).
- OSV-Scanner fixed versions are taken only from the matching ecosystem and distribution release.
- Advisories without a CVE merge on a shared GHSA alias.
- OSV-Scanner gained an `archive` mode for scanning a saved image tarball without a Docker daemon.

### Detection coverage improvements

A later pass added 19 CVE-specific templates for widely exploited KEV CVEs with publicly documented request indicators, including CVE-2026-140097, and 7 class templates for XSS, XXE, prototype pollution, CRLF injection, eval injection, LDAP injection and server-side template injection. CVE-2026-123158 remains explicitly uncovered. All 50 templates passed the existing validation.

| Measure | Before | After |
|---|---|---|
| Templates | 24 | 50 |
| CVE-specific CVEs | 21 | 48 |
| Real-world CVEs with any detection | 98 / 3,571 (2.7%) | 159 / 3,571 (4.5%) |
| Real-world KEV target/CVE pairs covered | 0 / 3 | 2 / 3 |
| Internet-facing gaps covered | 5 / 40 (12.5%) | 10 / 40 (25.0%) |
| Internet-facing `--include-patchable` gaps covered | 13 / 74 (17.6%) | 24 / 74 (32.4%) |

## Detection benchmark

The benchmark checks that every built-in detection template can be built, converted to its output formats and matched correctly against test events. It also measures how fast the pipeline runs. It was run with `patchgap bench --runs 5`.

| Metric | Result |
|---|---|
| Templates validated | 50 / 50 |
| Detection rate | 100.0% (358 / 358) |
| False positives | 0 / 27,006 |
| Rule build, conversion and validation | p50 8.44 ms, p95 12.22 ms |
| Full sample pipeline (import, merge, open gaps, validate) | 176.2 ms median |
| Replay | 1,807 events in 17.8 ms median (223,832 rule evaluations/s) |
| Audit chain | Verified, 69 entries |

These results show that the templates and the rule engine work as intended and that the pipeline is fast on the sample data. They do not show how accurate the rules would be in production. The attack-like events are synthetic examples written for each template, plus case and context variations. The benign events are each template's look-alikes, a shared corpus of ordinary traffic and 500 generated events. Because these events were authored alongside the templates, rules should be tuned against real traffic before deployment.

### Per-template results

The 50 templates consist of 38 CVE-specific templates covering 48 CVEs and 12 class-based templates. The table lists each template's log source, results and output formats.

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
| vite-virtual-module | CVE-2026-140097 | webserver | 9/9 | 0/541 | sigma, kql, spl |
| toolshell | CVE-2025-53770, CVE-2025-53771, CVE-2025-49704, CVE-2025-49706 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| panos-globalprotect | CVE-2024-3400 | webserver | 9/9 | 0/540 | sigma, kql, spl |
| cisco-iosxe-webui | CVE-2023-20198, CVE-2023-20273 | webserver | 6/6 | 0/541 | sigma, kql, spl |
| citrix-adc-traversal | CVE-2019-19781 | webserver | 9/9 | 0/540 | sigma, kql, spl |
| fortigate-sslvpn | CVE-2018-13379 | webserver | 9/9 | 0/540 | sigma, kql, spl |
| ivanti-path-bypass | CVE-2023-46805, CVE-2024-21887 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| screenconnect-setup | CVE-2024-1709 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| confluence-restore | CVE-2023-22518 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| confluence-text-inline | CVE-2023-22527 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| f5-bigip-icontrol | CVE-2022-1388 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| papercut-setup | CVE-2023-27350 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| proxyshell | CVE-2021-34473, CVE-2021-34523, CVE-2021-31207 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| teamcity-auth-bypass | CVE-2024-27198, CVE-2023-42793 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| sap-metadatauploader | CVE-2025-31324 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| fortios-auth-bypass | CVE-2022-40684 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| panos-auth-bypass | CVE-2024-0012 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| manageengine-logon | CVE-2021-40539 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| workspace-one-ssti | CVE-2022-22954 | webserver | 6/6 | 0/540 | sigma, kql, spl |
| class-traversal | CWE class | webserver | 9/9 | 0/540 | sigma, kql, spl |
| class-sqli | CWE class | webserver | 9/9 | 0/540 | sigma, kql, spl |
| class-cmdi | CWE class | webserver | 9/9 | 0/540 | sigma, kql, spl |
| class-ssrf | CWE class | webserver | 9/9 | 0/540 | sigma, kql, spl |
| class-rce-child | CWE class | process_creation | 6/6 | 0/541 | sigma, kql, spl, falco |
| class-xss | CWE class | webserver | 12/12 | 0/540 | sigma, kql, spl |
| class-xxe | CWE class | webserver | 9/9 | 0/540 | sigma, kql, spl |
| class-proto | CWE class | webserver | 9/9 | 0/540 | sigma, kql, spl |
| class-crlf | CWE class | webserver | 9/9 | 0/540 | sigma, kql, spl |
| class-eval | CWE class | webserver | 9/9 | 0/540 | sigma, kql, spl |
| class-ldap | CWE class | webserver | 9/9 | 0/540 | sigma, kql, spl |
| class-ssti | CWE class | webserver | 9/9 | 0/540 | sigma, kql, spl |

Every template caught all of its attack-like events and raised no false positives. All templates convert to Sigma, Splunk SPL and Sentinel KQL. Falco output is available only for the 5 process and network templates, because Falco observes runtime activity rather than web server logs.

## Integration verification

This section records which integrations were run against the real tool or service and which were only tested with samples or stubs.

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
| Gemini assistant (`gemini-3.5-flash-lite`, default) | Verified live | Full tool-calling answers in the CLI and dashboard. The demo video uses this model |
| Gemini Helium (`gemini-helium`) | Partially verified live | Returned valid tool calls, but repeated 503 overloads, timeouts and then the free-tier daily quota prevented a complete answer |
| OpenAI assistant (optional) | Mocked | Covered by a mocked tool-loop test |
| MCP server | Verified with the MCP SDK client | Stdio handshake and tool calls on Windows and Linux in CI, plus a live Trivy scan through MCP |

The core scanners, threat intelligence feeds and rule conversion were verified live. Snyk Code, the Snyk REST API, GitHub issue pushing and the OpenAI assistant were not run against their live services, and the generated Splunk and Sentinel queries were not executed inside those platforms.

<p align="center"><img src="assets/results/integrations.png" alt="Scanner integrations" width="90%"></p>
<p align="center"><b>Figure 5: Scanner integrations</b></p>

The Integrations view of the real-world workspace shows all six scanners available for live scanning, with Snyk connected through the CLI login. The finding counts beside each scanner match the per-scanner totals from the real-world validation. SARIF is import-only by design. The threat intelligence panel confirms the refreshed CISA KEV 2026.12.23 and EPSS 2026-12-27 feeds.

### Live Snyk run

Before the real-world validation, Snyk was checked on a small local npm project pinning lodash 4.17.15, minimist 1.2.5 and axios 0.21.0. It ran through PatchGap using the Snyk CLI's own `snyk auth` login, and nothing was monitored or imported into Snyk.

| Measure | Result |
|---|---|
| Snyk exit code | 1 (vulnerabilities found) |
| Findings parsed | 44 of 44 reported |
| Severity | 2 critical, 17 high, 24 medium, 1 low |
| Packages | axios 35, lodash 8, minimist 1 |
| Example | CVE-2021-23337, lodash 4.17.15 fixed in 4.17.21, CVSS 7.2, CWE-94 |
| Scan time | 11.4 s |

PatchGap parsed every finding Snyk returned and kept the details needed for prioritization, including the fixed version, CVSS score and CWE. The commands are in [Appendix B](#appendix-b-cli-output).

### Live scanner run

An earlier run exercised Trivy, Grype, OSV-Scanner, Gitleaks and Checkov on a set of small fixtures to confirm each adapter works end to end.

| Measure | Result |
|---|---|
| Scanner reports | 281 |
| Merged findings | 260 |
| Confirmed by more than one scanner | 12 |
| CISA KEV findings | 8 |
| Per scanner | Trivy 125, Grype 120, Checkov 24, OSV-Scanner 11, Gitleaks 1 |

Most fixtures were scanned by a single tool, which is why overlap is low here. On the `app2` fixture, Grype, OSV-Scanner and Trivy were merged into shared findings.

<p align="center"><img src="assets/results/live-scanner-run.png" alt="Live scanner run" width="90%"></p>
<p align="center"><b>Figure 6: Live scanner run</b></p>

The Findings view of that earlier workspace matches the totals above. The list is filtered to `app2`, where the same Log4j and Commons Text vulnerabilities were reported by Grype, OSV-Scanner and Trivy and appear once each.

### Live rescan

A rescan confirms that a patch gap closes once the vulnerability is fixed. A manifest pinning commons-text 1.9 was scanned and a gap was opened for CVE-2022-42889. The pin was then raised to 1.10.0 and Trivy was run again with `--rescan`. The gap closed, and its detection rule and compensating controls were retired. This matters operationally because temporary rules should not linger after the fix is in place. The full output is in [Appendix B](#appendix-b-cli-output).

### Live Gemini assistant

The built-in assistant was tested with Gemini. `gemini-3.5-flash-lite` is the default because it completed full tool-calling answers on the free API tier. `gemini-helium` remains available through `PATCHGAP_MODEL`; `gemini-4-carbon` and `gemini-4-neon` require a paid tier. During earlier testing `gemini-helium` was overloaded and its free-tier daily request quota ran out, so the complete live runs and `docs/demo.mp4` used `gemini-3.5-flash-lite`.

In the CLI, the assistant looked up CVE-2021-44228 and reported that it was covered with 2 rules and 3 hits. In the dashboard, asked "Which patch gap should we handle first, and why?", it named G-75BF25 (CVE-2021-44228, P1) after calling `list_gaps` and `get_gap`. This shows the assistant answering from workspace data through its tools.

### MCP server

The MCP server was tested to confirm that an external client can start it, discover its tools and get correct answers over stdio. This matters because an assistant is only as reliable as the data the server returns.

| Check | Result |
|---|---|
| Tools exposed | 16 (11 read-only, 5 state-changing) |
| Tools in read-only mode | 11 |
| Stdio handshake and tool call | Passed for both `patchgap mcp` and `python -m patchgap.mcp_server` |
| Platforms | GitHub Actions on Windows and Ubuntu with Python 3.10 and 3.13 |
| Live scan through MCP | `run_scan` with Trivy on GoVWA returned 12 findings, matching the CLI scan |
| Windows setup script | Created a virtual environment, installed the MCP extra and merged a client config with a backup |

These checks show that the server speaks the protocol correctly on Windows and Linux and that its safety checks, such as read-only mode, path restrictions and credential redaction, behave as intended. The protocol checks used the official MCP SDK client rather than the Claude Desktop, Cursor or VS Code applications themselves.

## Sample workspace

The bundled sample workspace is a fictional environment used for the demo. It shows the full workflow from import through validation and log replay.

| Item | Count |
|---|---:|
| Assets | 7 |
| Scanner reports | 42 |
| Merged findings | 31 |
| Findings confirmed by more than one scanner | 5 |
| Findings in CISA KEV | 11 |
| Patch gaps opened | 17 |
| Covered by validated rules | 13 |
| No detection coverage | 4 |
| Validated rules | 15 / 15 |
| Compensating controls | 38 |
| Suspicious historical events | 7 |
| Gaps closed by the sample rescan | 4 |

Coverage here is much higher than in the real-world validation because the sample was built around well-known CVEs that PatchGap has templates for. It illustrates how the workflow operates and should not be read as a typical coverage rate.

<p align="center"><img src="assets/results/sample-gaps.png" alt="Sample workspace coverage" width="90%"></p>
<p align="center"><b>Figure 7: Sample workspace coverage</b></p>

The sample workspace shows 17 open gaps across 7 assets, with 13 covered and 4 without detection. All 15 rules passed validation, and replaying 1,807 historical events flagged 7 as suspicious. The view was captured before the sample rescan, so no gaps are closed yet.

<p align="center"><img src="assets/results/sample-validated-rule.png" alt="Validated CVE-specific rules" width="90%"></p>
<p align="center"><b>Figure 8: Validated CVE-specific rules</b></p>

CVE-2021-44228 (Log4Shell) on the checkout-api asset has CVE-specific coverage with two validated rules: one for the lookup pattern in web requests and one for a Java process connecting to LDAP or RMI. The second rule is also available as Falco output. The details panel shows the four scanners that reported the vulnerability and the recorded reason patching is delayed. As with Figure 4, each rule's validation counts come from its own test events rather than the larger benchmark corpus.

## Conclusions and limitations

PatchGap reliably ingests and merges output from six scanners on real projects, enriches the results with KEV and EPSS, and reduces a large backlog to a short list of tracked gaps. Its detection rules work as designed on synthetic test data, but on these real targets most vulnerabilities still received no detection coverage.

- **Low detection coverage:** CVE-specific templates exist for 48 CVEs. On the real-world targets, 4.5% of CVEs received detection coverage, including the Vite KEV entry. The OpenSSH KEV entry remains uncovered because its dependable signature needs correlated sshd authentication logs. Most remaining uncovered CVEs are memory-safety or denial-of-service weaknesses, or have no CWE.
- **Synthetic validation:** Benchmark and rule validation results come from synthetic events written alongside the templates. They do not estimate accuracy on production traffic.
- **Class-based rules are generic:** A class-based rule matches a broad weakness pattern and may not suit the specific vulnerability it is attached to.
- **Deduplication limits:** Misconfigurations and secrets reported under different rule IDs by different scanners stay separate, as do non-CVE advisories that share no GHSA alias.
- **Scanner disagreement:** Scanners differ in what they report, such as kernel headers, dev dependencies and unused modules. PatchGap merges what they report and does not judge which scanner is right.
- **Limited target set:** Eight targets is a small sample, and Snyk was run on only one image.
- **Unverified integrations:** Snyk Code, the Snyk REST API, GitHub issue pushing and the OpenAI assistant were not verified live, and Splunk and Sentinel queries were not run in those platforms.

## Appendix A: Automated test suite

The automated tests check PatchGap's behavior across its components. `PATCHGAP_LIVE_TRIVY=1 pytest -v` passed **136 / 136** tests in 12.20 s on the 8 vCPU machine with Python 3.13.5.

The suite covers scanner parsing and format detection, Snyk command construction and exit-code handling, Snyk REST pagination against a local stub server, secret redaction, custom adapters, deduplication, KEV/EPSS enrichment, prioritization, the rule engine, every detection template, gap lifecycle and rescan, audit tamper detection, persistence, export, ticketing, the agent tool loop, the CLI, the dashboard API, the MCP server, Windows compatibility handling and a live Trivy scan.

<details>
<summary>All 136 test cases</summary>

- `test_summary`
- `test_list_findings_filters_and_pages`
- `test_get_finding_sources`
- `test_gaps_rules_controls`
- `test_coverage_and_intel`
- `test_integrations_hide_secrets`
- `test_read_only_blocks_writes`
- `test_import_and_open`
- `test_allow_root`
- `test_run_scan_validates_targets`
- `test_refresh_intel`
- `test_redaction`
- `test_picks_up_external_changes`
- `test_windows_encodings`
- `test_platform_helpers`
- `test_export_windows_safe_names`
- `test_missing_sdk_message`
- `test_mcp_protocol_in_process`
- `test_mcp_stdio[args0]`
- `test_mcp_stdio[args1]`
- `test_config_merge`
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
- `test_every_template_validates[vite-virtual-module]`
- `test_every_template_validates[toolshell]`
- `test_every_template_validates[panos-globalprotect]`
- `test_every_template_validates[cisco-iosxe-webui]`
- `test_every_template_validates[citrix-adc-traversal]`
- `test_every_template_validates[fortigate-sslvpn]`
- `test_every_template_validates[ivanti-path-bypass]`
- `test_every_template_validates[screenconnect-setup]`
- `test_every_template_validates[confluence-restore]`
- `test_every_template_validates[confluence-text-inline]`
- `test_every_template_validates[f5-bigip-icontrol]`
- `test_every_template_validates[papercut-setup]`
- `test_every_template_validates[proxyshell]`
- `test_every_template_validates[teamcity-auth-bypass]`
- `test_every_template_validates[sap-metadatauploader]`
- `test_every_template_validates[fortios-auth-bypass]`
- `test_every_template_validates[panos-auth-bypass]`
- `test_every_template_validates[manageengine-logon]`
- `test_every_template_validates[workspace-one-ssti]`
- `test_every_template_validates[class-traversal]`
- `test_every_template_validates[class-sqli]`
- `test_every_template_validates[class-cmdi]`
- `test_every_template_validates[class-ssrf]`
- `test_every_template_validates[class-rce-child]`
- `test_every_template_validates[class-xss]`
- `test_every_template_validates[class-xxe]`
- `test_every_template_validates[class-proto]`
- `test_every_template_validates[class-crlf]`
- `test_every_template_validates[class-eval]`
- `test_every_template_validates[class-ldap]`
- `test_every_template_validates[class-ssti]`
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

## Appendix B: CLI output

These are the command-line sessions behind the integration checks above.

<details>
<summary>Live Snyk run</summary>

```text
$ patchgap integrations
snyk         Dependencies, code and containers               test,code,container          ready

$ patchgap scan snyk test ./snyk-sample --asset sample-app
snyk: 44 findings on sample-app
```

</details>

<details>
<summary>Live scanner run</summary>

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

</details>

<details>
<summary>Live rescan</summary>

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

</details>

<details>
<summary>Live Gemini assistant</summary>

```text
$ patchgap agent --ask "Summarize CVE-2021-44228 and whether its rules passed validation."
[gemini-api · gemini-3.5-flash-lite]
  -> tool overview({}): 31 findings, 17 open gaps, 15 validated rules
  -> tool find_findings({"query": "CVE-2021-44228"}): 1 matching findings
  -> tool get_gap({"gap": "CVE-2021-44228"}): CVE-2021-44228 on checkout-api: covered, 2 rules, 3 hits
```

</details>
