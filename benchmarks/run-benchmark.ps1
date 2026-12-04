param(
    [Parameter(Mandatory = $true)]
    [string]$Manifest,

    [string]$OutDir = ".\benchmarks\results\run",

    [string]$DepRisk = "deprisk",

    [string]$Analyzer = "",

    [int]$Seed = 42,

    [int]$Samples = 5000,

    [int]$MinCount = 5
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$common = @("--cases", $Manifest, "--seed", $Seed, "--samples", $Samples)
if (-not [string]::IsNullOrWhiteSpace($Analyzer)) {
    $common += @("--analyzer", $Analyzer)
}

Write-Host "[1/3] Running uncalibrated benchmark on dev split..."
& $DepRisk bench @common --split dev --format json --out (Join-Path $OutDir "bench-dev-uncalibrated.json")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[2/3] Calibrating Reach parameters on dev split..."
$paramsOut = Join-Path $OutDir "risk-params.calibrated.json"
& $DepRisk bench calibrate --cases $Manifest --min-count $MinCount --out $paramsOut $(if ($Analyzer) { @("--analyzer", $Analyzer) } else { @() })
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[3/3] Evaluating calibrated parameters on held-out test split..."
& $DepRisk bench @common --split test --risk-params $paramsOut --format json --out (Join-Path $OutDir "bench-test-calibrated.json")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Done. Untouched JSON outputs written to $OutDir"
