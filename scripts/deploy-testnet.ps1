param(
    [string]$KeysPath = "qorva-keys-v1.json",
    [string]$Source = "qorva-deployer",
    [string]$Network = "testnet",
    [string]$InitialMode = "Hybrid",
    [string]$FastTierLimit = "100000000"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $KeysPath)) {
    throw "Key bundle not found at $KeysPath. Run: .\target\debug\qorva-cli.exe keygen --out $KeysPath"
}

$wasmPath = "target\wasm32v1-none\release\qorva_vault.wasm"
if (-not (Test-Path $wasmPath)) {
    throw "WASM not found at $wasmPath. Build it first with: stellar contract build --package qorva-vault"
}

$k = Get-Content $KeysPath -Raw | ConvertFrom-Json
$stellar = "$env:USERPROFILE\.cargo\bin\stellar.exe"
if (-not (Test-Path $stellar)) { $stellar = "stellar" }

$modeNum = switch ($InitialMode) {
    "Hybrid" { "0" }
    "PurePq" { "1" }
    "Frozen" { "2" }
    default  { $InitialMode }
}

$argsList = @(
    "contract", "deploy",
    "--wasm", $wasmPath,
    "--source", $Source,
    "--network", $Network,
    "--",
    "--pq65_key", $k.ml_dsa_65.public_key_hex,
    "--recovery_pq87_key", $k.ml_dsa_87_recovery.public_key_hex,
    "--initial_mode", $modeNum,
    "--fast_tier_limit", $FastTierLimit
)

if ($InitialMode -eq "Hybrid") {
    $argsList += @("--ed25519_key", ('\"' + $k.ed25519.public_key_hex + '\"'))
    $argsList += @("--pq44_key", ('\"' + $k.ml_dsa_44.public_key_hex + '\"'))
}

Write-Host "Deploying QORVA Vault to $Network (mode=$InitialMode, fast_tier_limit=$FastTierLimit stroops)..." -ForegroundColor Cyan

$contractId = & $stellar @argsList
if ($LASTEXITCODE -ne 0) {
    throw "stellar contract deploy failed with exit code $LASTEXITCODE"
}

$contractId = ($contractId | Select-Object -Last 1).Trim()
Write-Host "QORVA Vault deployed on ${Network}: $contractId" -ForegroundColor Green
Write-Host "Stellar Lab: https://lab.stellar.org/r/testnet/contract/$contractId" -ForegroundColor Yellow
$contractId
