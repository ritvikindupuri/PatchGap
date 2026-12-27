# Sample dataset

A fictional company, Northwind, used to demo PatchGap without any scanner accounts.

- `assets.json`: asset inventory with owner, exposure, criticality and patch blockers.
- `scans/*-trivy.json`: recorded Trivy 0.77.0 output from small test manifests and an Alpine image, trimmed to selected findings and fields.
- `scans/checkout-grype.json`, `checkout-osv.json`, `billing-gitleaks.json`, `billing-checkov.json`: recorded output from Grype 0.124.0, OSV-Scanner 2.8.1, Gitleaks 8.30.1 and Checkov, trimmed. The Gitleaks entry is redacted.
- `scans/*snyk*.json`: hand-written samples that follow the Snyk CLI and Snyk REST API response formats. They were not produced by a live Snyk account, and the SNYK-* identifiers are illustrative.
- `scans/*.sarif`: SARIF 2.1.0 samples from a generic inventory scanner.
- `rescan/`: follow-up scans in which Log4Shell and the Next.js middleware bypass have been fixed.
- `logs/history.jsonl`: synthetic log events. The few attack-like events contain only inert indicator fragments and documentation IP ranges.
