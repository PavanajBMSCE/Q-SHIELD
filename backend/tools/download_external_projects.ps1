# Q-SHIELD external-project downloader: no Git, no tar.exe, resumable.
# Run from Q-SHIELD\backend. Fixed source revisions are used for all libraries.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }

$backend = (Get-Location).Path
$projectRoot = (Resolve-Path (Join-Path $backend '..')).Path
$root = Join-Path $projectRoot 'independent_projects'
New-Item -ItemType Directory -Force -Path $root | Out-Null
$manifestDir = Join-Path $backend 'evaluation\experiment_runs'
New-Item -ItemType Directory -Force -Path $manifestDir | Out-Null
$tempRoot = Join-Path $root '_download_tmp'
New-Item -ItemType Directory -Force -Path $tempRoot | Out-Null
$extractor = Join-Path $backend 'tools\extract_tar_gz.py'
if (-not (Test-Path -LiteralPath $extractor)) { throw "Missing Python extractor: $extractor. Extract the complete kit, including extract_tar_gz.py." }

function Get-FileSha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Download-File([string]$Url, [string]$Destination) {
    if (Test-Path -LiteralPath $Destination) { Remove-Item -LiteralPath $Destination -Force }
    Write-Host "Downloading $Url" -ForegroundColor Cyan
    # UseBasicParsing avoids the legacy Internet Explorer HTML parser in Windows PowerShell 5.1.
    Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Destination -Headers @{ 'User-Agent' = 'Q-SHIELD-External-Project-Evaluation/1.1'; 'Accept' = 'application/octet-stream' }
    if (-not (Test-Path -LiteralPath $Destination) -or (Get-Item -LiteralPath $Destination).Length -lt 1000) {
        throw "Download appears incomplete or too small: $Destination"
    }
}
function Expand-ArchiveWithPython([string]$Archive, [string]$Destination, [string]$Label, [int]$StripComponents = 1) {
    if (Test-Path -LiteralPath $Destination) { Remove-Item -LiteralPath $Destination -Recurse -Force }
    $staging = Join-Path $tempRoot ($Label + '_extracted')
    if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $staging | Out-Null
    Write-Host "Extracting $Label with Python tarfile..." -ForegroundColor Cyan
    & python $extractor --archive $Archive --destination $staging --strip-components $StripComponents
    if ($LASTEXITCODE -ne 0) { throw "Python tar extraction failed for $Label (exit $LASTEXITCODE)." }
    Move-Item -LiteralPath $staging -Destination $Destination
}
function Ensure-Project([string]$Label, [string]$Url, [string]$ArchiveName, [string]$Destination, [string]$ExpectedRelativePath, [int]$StripComponents = 1) {
    $archive = Join-Path $tempRoot $ArchiveName
    if (Test-Path -LiteralPath (Join-Path $Destination $ExpectedRelativePath)) {
        Write-Host "$Label source already exists; preserving downloaded project." -ForegroundColor Green
        if (-not (Test-Path -LiteralPath $archive)) { Download-File $Url $archive }
    } else {
        Download-File $Url $archive
        Expand-ArchiveWithPython $archive $Destination $Label $StripComponents
        if (-not (Test-Path -LiteralPath (Join-Path $Destination $ExpectedRelativePath))) {
            throw "$Label archive extracted, but expected path '$ExpectedRelativePath' was not found under $Destination."
        }
    }
    return (Get-FileSha256 $archive)
}

# 1) pyca/cryptography 51.0.1 at the upstream tagged commit.
$pycaCommit = '0221b028c126b682abadbc37f56f6ca2a2a453f3'
$pycaUrl = "https://codeload.github.com/pyca/cryptography/tar.gz/$pycaCommit"
$pycaHash = Ensure-Project 'pyca_cryptography' $pycaUrl 'pyca-cryptography-51.0.1.tar.gz' (Join-Path $root 'pyca-cryptography') 'src\cryptography\__init__.py' 1
Write-Host "pyca/cryptography 51.0.1 pinned commit: $pycaCommit" -ForegroundColor Green

# 2) golang.org/x/crypto v0.50.0. Google Gitiles triggered an automated CAPTCHA
# for this network, so retrieve the same commit from the golang/crypto GitHub mirror.
# The full commit ID is unchanged and is independently visible on both hosts.
$goCommit = '03ca0dcccbd37ba6be80adf74dde8d78a4d72817'
$goUrl = "https://codeload.github.com/golang/crypto/tar.gz/$goCommit"
$goHash = Ensure-Project 'golang_xcrypto' $goUrl 'go-crypto-v0.50.0.tar.gz' (Join-Path $root 'golang-crypto') 'go.mod' 1
Write-Host "golang.org/x/crypto v0.50.0 pinned commit: $goCommit (GitHub mirror archive)" -ForegroundColor Green

# 3) libsodium 1.0.21 official upstream source release.
$libsodiumUrl = 'https://download.libsodium.org/libsodium/releases/libsodium-1.0.21.tar.gz'
$libsodiumHash = Ensure-Project 'libsodium_1_0_21' $libsodiumUrl 'libsodium-1.0.21.tar.gz' (Join-Path $root 'libsodium-1.0.21') 'src\libsodium' 1
Write-Host "libsodium 1.0.21 archive SHA-256: $libsodiumHash" -ForegroundColor Green

# 4) Supplementary vendor-authored challenge sample. Capture exact commit from GitHub API.
$qryptiveApi = 'https://api.github.com/repos/qryptive/example-vulnerable-app/commits?per_page=1'
$qryptiveResponse = Invoke-RestMethod -UseBasicParsing -Uri $qryptiveApi -Headers @{ 'User-Agent' = 'Q-SHIELD-External-Project-Evaluation/1.1'; 'Accept' = 'application/vnd.github+json' }
if ($qryptiveResponse -is [System.Array]) { $qryptiveCommit = [string]$qryptiveResponse[0].sha } else { $qryptiveCommit = [string]$qryptiveResponse.sha }
if ($qryptiveCommit -notmatch '^[0-9a-fA-F]{40}$') { throw 'Could not resolve a full 40-character Qryptive repository commit from GitHub API.' }
$qryptiveUrl = "https://codeload.github.com/qryptive/example-vulnerable-app/tar.gz/$qryptiveCommit"
$qryptiveHash = Ensure-Project 'qryptive_sample' $qryptiveUrl 'qryptive-example-vulnerable-app.tar.gz' (Join-Path $root 'qryptive-example-vulnerable-app') 'src' 1
Write-Host "Qryptive vendor sample commit captured: $qryptiveCommit" -ForegroundColor Yellow

$manifest = [ordered]@{
    generated_at_utc = [DateTime]::UtcNow.ToString('o')
    download_method = 'Pinned source archives; Git not required; Python tarfile extraction; resumable'
    projects = @(
        [ordered]@{ name='pyca_cryptography'; version='51.0.1'; revision=$pycaCommit; source_url=$pycaUrl; archive_sha256=$pycaHash; source_root='independent_projects/pyca-cryptography/src/cryptography'; classification='public cryptographic library; fixed release commit' },
        [ordered]@{ name='golang_xcrypto'; version='v0.50.0'; revision=$goCommit; source_repository='https://github.com/golang/crypto'; canonical_repository='https://go.googlesource.com/crypto'; source_url=$goUrl; archive_sha256=$goHash; source_root='independent_projects/golang-crypto'; classification='public cryptographic packages; fixed upstream commit retrieved from GitHub mirror due Gitiles CAPTCHA' },
        [ordered]@{ name='libsodium'; version='1.0.21'; revision=$null; source_url=$libsodiumUrl; archive_sha256=$libsodiumHash; source_root='independent_projects/libsodium-1.0.21/src/libsodium'; classification='official upstream source release archive' },
        [ordered]@{ name='qryptive_vulnerable_sample'; version='commit-snapshot'; revision=$qryptiveCommit; source_url=$qryptiveUrl; archive_sha256=$qryptiveHash; source_root='independent_projects/qryptive-example-vulnerable-app/src'; classification='vendor-authored intentionally vulnerable challenge sample; report separately' }
    )
}
$manifestPath = Join-Path $manifestDir 'external_projects_download_manifest.json'
$manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
Write-Host ''
Write-Host "Source archives downloaded/verified under: $root" -ForegroundColor Green
Write-Host "Provenance manifest saved: $manifestPath" -ForegroundColor Green
Write-Host 'Temporary downloads are retained under independent_projects\_download_tmp so interrupted runs can resume.' -ForegroundColor DarkGray
