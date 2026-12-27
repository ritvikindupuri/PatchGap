<#
.SYNOPSIS
  Installs PatchGap with its MCP server into a local virtual environment.

.DESCRIPTION
  Creates .venv in the repository, installs PatchGap with the MCP extra, and prints
  the configuration for an MCP client. Nothing outside the repository is changed
  unless -WriteConfig is given.

.EXAMPLE
  .\scripts\setup-windows.ps1
.EXAMPLE
  .\scripts\setup-windows.ps1 -Client cursor -WriteConfig
#>
[CmdletBinding()]
param(
    [ValidateSet("claude", "cursor", "vscode")]
    [string]$Client = "claude",
    [string]$Workspace = (Join-Path $env:USERPROFILE ".patchgap"),
    [switch]$ReadOnly,
    [switch]$WriteConfig,
    [switch]$Force,
    [string]$ConfigPath = "",
    [switch]$SkipInstall
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Venv = Join-Path $Root ".venv"
$Python = Join-Path $Venv "Scripts\python.exe"

function Invoke-Checked {
    param([string]$Exe, [string[]]$Arguments)
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Exe $($Arguments -join ' ') failed with exit code $LASTEXITCODE" }
}

if (-not (Test-Path $Python)) {
    $launcher = $null
    $prefix = @()
    if (Get-Command py -ErrorAction SilentlyContinue) { $launcher = "py"; $prefix = @("-3") }
    elseif (Get-Command python -ErrorAction SilentlyContinue) { $launcher = "python" }
    else { throw "Python 3.10 or newer was not found. Install it from https://www.python.org/downloads/windows/ and try again." }
    & $launcher @prefix -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
    if ($LASTEXITCODE -ne 0) { throw "PatchGap needs Python 3.10 or newer." }
    Write-Host "Creating virtual environment in $Venv"
    Invoke-Checked $launcher ($prefix + @("-m", "venv", $Venv))
}

if (-not $SkipInstall) {
    Write-Host "Installing PatchGap with MCP support"
    Invoke-Checked $Python @("-m", "pip", "install", "--disable-pip-version-check", "--upgrade", "pip")
    Invoke-Checked $Python @("-m", "pip", "install", "--disable-pip-version-check", "-e", "$Root[mcp]")
}

Invoke-Checked $Python @("-c", "import mcp, patchgap.mcp_server")

$Workspace = [System.IO.Path]::GetFullPath($Workspace)
$cfg = @((Join-Path $PSScriptRoot "mcp_config.py"), "--client", $Client, "--python", $Python, "--workspace", $Workspace)
if ($ReadOnly) { $cfg += "--read-only" }
if ($WriteConfig) { $cfg += "--write" }
if ($Force) { $cfg += "--force" }
if ($ConfigPath) { $cfg += @("--config", [System.IO.Path]::GetFullPath($ConfigPath)) }
Invoke-Checked $Python $cfg

Write-Host ""
Write-Host "PatchGap is installed. Restart your MCP client after adding the configuration."
Write-Host ('To try it with sample data: & "' + $Python + '" -m patchgap --home "' + $Workspace + '" demo')
