$ErrorActionPreference = 'Continue'
$BackendRoot = Split-Path -Parent $PSScriptRoot
Set-Location $BackendRoot
$OutputDir = Join-Path $BackendRoot 'evaluation\experiment_runs'
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$Log = Join-Path $OutputDir 'windows_revision_check_log.txt'
"Q-SHIELD IEEE revision checks - $(Get-Date -Format o)" | Set-Content $Log

function Invoke-Check($Title, $Command, $Arguments) {
    "`n=== $Title ===" | Tee-Object -FilePath $Log -Append
    & $Command @Arguments 2>&1 | Tee-Object -FilePath $Log -Append
    $script:LastExit = $LASTEXITCODE
    "Exit code: $script:LastExit" | Tee-Object -FilePath $Log -Append
    if ($script:LastExit -ne 0) { $script:Failures += $Title }
}

$Failures = @()
Invoke-Check 'Python and cryptography versions' 'python' @('-c', "import sys,cryptography; print(sys.version); print('cryptography',cryptography.__version__)")
Invoke-Check 'Backend regression suite' 'python' @('-m','pytest','-q')
Invoke-Check 'Comparison matcher validation' 'python' @('tools/run_comparison_matcher_validation.py')
Invoke-Check 'Controlled project comparisons' 'python' @('tools/run_project_comparison_experiments.py')
Invoke-Check 'Scanner controlled corpus' 'python' @('tools/evaluate_scanner_corpus.py')
Invoke-Check 'Readiness sensitivity analysis' 'python' @('tools/analyze_readiness_sensitivity.py')
Invoke-Check 'Synthetic comparison scalability' 'python' @('tools/evaluate_comparison_scalability.py')
Invoke-Check 'Q-SHIELD own-source scale test' 'python' @('tools/evaluate_self_repository_scale.py')
Invoke-Check 'Python provider benchmark' 'python' @('tools/run_full_provider_benchmark.py')
if (Get-Command openssl -ErrorAction SilentlyContinue) {
    Invoke-Check 'OpenSSL PQC primitive verification' 'python' @('tools/verify_pqc_openssl_provider.py')
} else {
    "`n=== OpenSSL PQC primitive verification ===`nSkipped: OpenSSL CLI not found on PATH." | Tee-Object -FilePath $Log -Append
}

"`n=== SUMMARY ===" | Tee-Object -FilePath $Log -Append
if ($Failures.Count -eq 0) {
    'All commands completed without a non-zero exit code. Review skipped provider-dependent pytest cases and unavailable benchmark algorithms in the log.' | Tee-Object -FilePath $Log -Append
} else {
    ('Failed commands: ' + ($Failures -join ', ')) | Tee-Object -FilePath $Log -Append
}
"Log: $Log"
