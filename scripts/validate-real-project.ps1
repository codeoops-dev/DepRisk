<#
.SYNOPSIS
  Reproducible real-world validation harness for DepRisk (S47).
  Runs scan, graph, match, rank, reach (optional), catalog build, plan (MILP+CVaR),
  verify (SPARK kernel if provided), apply --dry-run, and audit verify on any real
  NuGet or npm project and writes a structured validation-report.md.

.EXAMPLE
  .\scripts\validate-real-project.ps1 -ProjectPath "C:\path\to\real-app" -Advisories "C:\feeds\NuGet-all.zip" -OutDir ".\validation-out"
#>
param(
    [Parameter(Mandatory = $true)]  [string]$ProjectPath,
    [Parameter(Mandatory = $true)]  [string]$Advisories,
    [string]$OutDir = ".\deprisk-validation",
    [string]$Epss = "",
    [string]$Kev = "",
    [string]$Symbols = "",
    [string]$Kernel = "",
    [string]$Budget = "6h",
    [string]$DepriskBin = "deprisk"
)

$ErrorActionPreference = "Stop"

$FullProj = (Resolve-Path $ProjectPath).Path
$FullAdv = (Resolve-Path $Advisories).Path
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$FullOut = (Resolve-Path $OutDir).Path

function Invoke-Step {
    param([string]$Name, [string[]]$Args)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    & $DepriskBin @Args
    $rc = $LASTEXITCODE
    $sw.Stop()
    return [PSCustomObject]@{
        Step     = $Name
        ExitCode = $rc
        Seconds  = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
    }
}

$results = @()

Push-Location $FullOut
try {
    if (-not (Test-Path ".deprisk")) {
        $results += Invoke-Step "init" @("init", ".")
    }

    $results += Invoke-Step "doctor" @("doctor", "--format", "json")
    $results += Invoke-Step "scan"   @("scan", $FullProj, "--format", "json", "--out", "scan.json")
    $results += Invoke-Step "graph"  @("graph", $FullProj, "--format", "dot", "--out", "graph.dot")
    $results += Invoke-Step "match"  @("match", $FullProj, "--advisories", $FullAdv, "--format", "json", "--out", "match.json")

    $rankArgs = @("rank", $FullProj, "--advisories", $FullAdv, "--format", "json", "--out", "rank.json")
    if ($Epss)    { $rankArgs += @("--epss", (Resolve-Path $Epss).Path) }
    if ($Kev)     { $rankArgs += @("--kev", (Resolve-Path $Kev).Path) }
    if ($Symbols) { $rankArgs += @("--symbols", (Resolve-Path $Symbols).Path) }
    $results += Invoke-Step "rank" $rankArgs

    $catStep = Invoke-Step "catalog build" @("catalog", "build", $FullProj, "--out", "catalog.json")
    $results += $catStep

    if ($catStep.ExitCode -eq 0 -and (Test-Path "catalog.json")) {
        $planArgs = @("plan", $FullProj, "--advisories", $FullAdv, "--catalog", "catalog.json", "--budget", $Budget, "--solver", "milp", "--format", "json", "--out", "plan.json")
        if ($Epss) { $planArgs += @("--epss", (Resolve-Path $Epss).Path) }
        if ($Kev)  { $planArgs += @("--kev", (Resolve-Path $Kev).Path) }
        $planStep = Invoke-Step "plan (milp)" $planArgs
        $results += $planStep

        if ($planStep.ExitCode -eq 0 -and (Test-Path "plan.json")) {
            $verifyArgs = @("verify", "plan.json", $FullProj, "--advisories", $FullAdv, "--catalog", "catalog.json", "--format", "json", "--out", "verdict.json")
            if ($Kernel) { $verifyArgs += @("--kernel", (Resolve-Path $Kernel).Path) }
            $results += Invoke-Step "verify" $verifyArgs
            $results += Invoke-Step "apply --dry-run" @("apply", "plan.json", "--dry-run", $FullProj)
        }
    }

    $results += Invoke-Step "audit verify" @("audit", "verify")

    $md = @()
    $md += "# DepRisk Real-World Validation Report"
    $md += ""
    $md += "- **Project:** ``$FullProj``"
    $md += "- **Timestamp (UTC):** $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    $md += "- **Budget:** ``$Budget``"
    $md += "- **Kernel:** $(if ($Kernel) { "Ada/SPARK (``$Kernel``)" } else { "C# reference (``PlanVerifier``)" })"
    $md += ""
    $md += "| Step | Exit Code | Duration (s) |"
    $md += "|---|---:|---:|"
    foreach ($r in $results) {
        $md += "| $($r.Step) | $($r.ExitCode) | $($r.Seconds) |"
    }

    $md -join "`n" | Set-Content -Path "validation-report.md" -Encoding UTF8
    Write-Host ""
    Write-Host "Validation complete. Report written to: $(Join-Path $FullOut 'validation-report.md')"
}
finally {
    Pop-Location
}
