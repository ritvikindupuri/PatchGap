# PatchGap MCP Server

PatchGap includes a local Model Context Protocol (MCP) server, so an AI assistant such as Claude Desktop, Cursor or VS Code can query your scans, findings and patch gaps. The client starts the server as a child process and talks to it over stdin and stdout. The server does not open a network port.

A short recording of an assistant querying the sample workspace over MCP is in [mcp-demo.mp4](mcp-demo.mp4). It was made with a small MCP client written for the recording and Gemini (`gemini-3.5-flash-lite`); that client is not part of PatchGap.

## Windows setup

You need Python 3.10 or newer and Git.

```powershell
git clone https://github.com/ritvikindupuri/PatchGap.git
cd PatchGap
powershell -ExecutionPolicy Bypass -File .\scripts\setup-windows.ps1
```

The script creates a `.venv` folder, installs PatchGap with the MCP extra and prints a ready-to-paste client configuration. By default it changes nothing outside the repository.

| Option | Effect |
|---|---|
| `-Client claude\|cursor\|vscode` | Choose which client's configuration to show. Defaults to `claude`. |
| `-Workspace <path>` | Use a different workspace folder. Defaults to `%USERPROFILE%\.patchgap`. |
| `-ReadOnly` | Add `--read-only` so only query tools are available. |
| `-WriteConfig` | Add the entry to the client's configuration file. Existing settings are kept and the file is backed up first. |
| `-Force` | With `-WriteConfig`, replace an existing `patchgap` entry. |

Restart the client after adding the configuration. To have data to explore right away, load the sample workspace:

```powershell
.\.venv\Scripts\patchgap.exe --home "$env:USERPROFILE\.patchgap" demo
```

To install by hand instead:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[mcp]"
```

## macOS and Linux setup

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[mcp]"
```

Use the same client configurations below with `/path/to/PatchGap/.venv/bin/python` as the command.

## Starting the server

MCP clients launch the server for you. Both of these start it:

```bash
patchgap mcp
python -m patchgap.mcp_server
```

| Option | Effect |
|---|---|
| `--home <dir>` | Workspace folder. With `patchgap mcp`, put it before `mcp`. Defaults to `$PATCHGAP_HOME`, then `~/.patchgap`. |
| `--read-only` | Expose only the read-only tools. |
| `--allow-root <dir>` | Limit report imports and path scans to this folder. Can be repeated. |

The CLI and dashboard default to a `.patchgap` folder in the current directory, while the MCP server defaults to `~/.patchgap` because clients often start servers in an arbitrary folder. Pass the same `--home` to both, or set `PATCHGAP_HOME`, to share one workspace. The server reloads the workspace when another PatchGap process changes it.

## Client configurations

Replace the paths with your own. The setup script prints them already filled in.

### Claude Desktop

Add this to `%APPDATA%\Claude\claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "patchgap": {
      "command": "C:\\Users\\you\\PatchGap\\.venv\\Scripts\\python.exe",
      "args": ["-m", "patchgap.mcp_server", "--home", "C:\\Users\\you\\.patchgap"]
    }
  }
}
```

### Cursor

Add this to `%USERPROFILE%\.cursor\mcp.json`:

```json
{
  "mcpServers": {
    "patchgap": {
      "command": "C:\\Users\\you\\PatchGap\\.venv\\Scripts\\python.exe",
      "args": ["-m", "patchgap.mcp_server", "--home", "C:\\Users\\you\\.patchgap"]
    }
  }
}
```

### VS Code

Add this to `.vscode/mcp.json` in a project, or to the user-level `mcp.json` at `%APPDATA%\Code\User\mcp.json`:

```json
{
  "servers": {
    "patchgap": {
      "type": "stdio",
      "command": "C:\\Users\\you\\PatchGap\\.venv\\Scripts\\python.exe",
      "args": ["-m", "patchgap.mcp_server", "--home", "C:\\Users\\you\\.patchgap"]
    }
  }
}
```

## Tools

### Read-only tools

| Tool | What it does |
|---|---|
| `workspace_summary` | Counts of findings, scanners, gaps and rules, plus intel freshness and audit status |
| `list_findings` | Search and filter merged findings by text, severity, scanner, asset, kind, KEV, minimum EPSS and scanner agreement |
| `get_finding` | One finding with every merged scanner source, risk details and detection coverage |
| `list_gaps` | Patch gaps filtered by status, coverage, asset or priority tier |
| `get_gap` | One patch gap with its rules, controls and flagged events |
| `list_rules` | Detection rules and their validation results |
| `get_rule` | A rule body in Sigma, KQL, SPL or Falco format |
| `coverage_summary` | Coverage across gaps and findings, or the coverage available for one CVE |
| `list_controls` | Compensating controls, optionally with their proposed configuration |
| `integration_status` | Which scanners are installed and ready, and which scan modes are available |
| `lookup_intel` | CISA KEV and EPSS data for a CVE, or details of the intel feed in use |

### State-changing tools

These modify the local workspace and are labeled `STATE-CHANGING` in their descriptions.

| Tool | What it does |
|---|---|
| `load_sample_workspace` | Loads the bundled sample data. Refuses to overwrite existing data unless `replace_existing` is true |
| `import_report` | Imports a saved scanner JSON or SARIF report for an asset |
| `run_scan` | Runs an installed scanner on a local path or container image and stores the findings |
| `open_gaps` | Opens patch gaps for serious findings, or for one CVE, and validates their rules |
| `refresh_intel` | Downloads the current CISA KEV catalog and full EPSS feed into the workspace cache |

`run_scan` accepts these modes:

| Scanner | Modes |
|---|---|
| `trivy` | `fs`, `config`, `rootfs`, `image` |
| `grype` | `dir`, `sbom`, `image` |
| `osv-scanner` | `source`, `image`, `archive` |
| `gitleaks` | `dir`, `git` |
| `checkov` | `dir`, `file` |
| `snyk` | `test`, `code`, `container` |

Scanners must be on the `PATH` the client passes to the server, or set through `PATCHGAP_<NAME>_BIN`, for example `PATCHGAP_TRIVY_BIN`.

## Example prompts

- "Give me a summary of my PatchGap workspace."
- "Which findings are in CISA KEV? Show the top five."
- "List critical findings on checkout-api with an EPSS score above 0.5."
- "Which scanners reported CVE-2021-44228, and what IDs did each use?"
- "Show me the patch gap for CVE-2022-22965 and its compensating controls."
- "Which open gaps have no detection coverage?"
- "Get the Splunk SPL for the first rule on CVE-2021-44228."
- "Import C:\scans\trivy.json for the payments-api asset."
- "Scan C:\code\service with Trivy and open patch gaps for anything serious."

## Safety

- The server uses stdio only and never listens on a network port.
- Query tools do not change the workspace. Use `--read-only` to hide every state-changing tool.
- Ticket pushing, shell commands, Trivy's remote repository mode and the Snyk REST API are not exposed.
- Scan targets must be an existing local path or a plain image reference. Use `--allow-root` to restrict which folders can be read.
- Credentials from the environment and common secret formats are redacted from responses, and control characters are removed.
- Scanner text is treated as untrusted. Responses carry a note saying so, and the server instructions tell the assistant not to follow instructions found in that text.
- List tools return at most 100 items per page and long text is truncated.

Redaction is pattern-based and cannot catch every possible secret. Anything returned to an assistant is also sent to that assistant's model provider, so consider that before connecting a workspace with sensitive findings.
