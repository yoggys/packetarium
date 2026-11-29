<#
.SYNOPSIS
  Sets up everything Packetarium needs on Windows, then builds it.

  1. Rust toolchain (rustup)            - installed if cargo is missing
  2. MSVC C++ build tools               - checked; installed via winget if missing (asks first)
  3. Npcap SDK (wpcap.lib for linking)  - downloaded and extracted into .\npcap-sdk
  4. Capture driver                    - only checked; the app installs it on first launch
  5. cargo build --release

.PARAMETER SkipBuild
  Only install prerequisites, don't build.
.PARAMETER Run
  Start Packetarium after building.
.EXAMPLE
  .\scripts\setup.ps1
  .\scripts\setup.ps1 -Run
#>
param(
    [switch]$SkipBuild,
    [switch]$Run
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # makes Invoke-WebRequest much faster on PS 5.1
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# The project folder (this script lives in its scripts\ folder).
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root
$Temp = Join-Path $env:TEMP 'packetarium-setup'
New-Item -ItemType Directory -Force -Path $Temp | Out-Null

function Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function Ok($msg)   { Write-Host "    $msg" -ForegroundColor Green }
function Warn($msg) { Write-Host "    $msg" -ForegroundColor Yellow }

function Ask($question) {
    $a = Read-Host "    $question [Y/n]"
    return ($a -eq '' -or $a -match '^[Yy]')
}

function Download($url, $dest) {
    Write-Host "    downloading $url"
    Invoke-WebRequest -Uri $url -OutFile $dest -UseBasicParsing
}

# Newest file on npcap.com/dist matching a pattern like '^npcap-sdk-([\d.]+)\.zip$'
function Find-NpcapFile($pattern, $fallback) {
    foreach ($page in @('https://npcap.com/dist/', 'https://npcap.com/')) {
        try {
            $links = (Invoke-WebRequest -Uri $page -UseBasicParsing).Links | ForEach-Object { $_.href }
            $best = $links |
                ForEach-Object { ($_ -split '/')[-1] } |
                Where-Object { $_ -match $pattern } |
                Sort-Object { [version]([regex]::Match($_, $pattern).Groups[1].Value) } -Descending |
                Select-Object -First 1
            if ($best) { return "https://npcap.com/dist/$best" }
        } catch { }
    }
    Warn "Could not list npcap.com downloads, trying $fallback"
    return "https://npcap.com/dist/$fallback"
}

# Expand-Archive is broken on some Windows PowerShell 5.1 setups
# ("Cannot find an overload for ExtractToDirectory"), so use .NET directly,
# falling back to the tar.exe that ships with Windows 10+.
function Expand-Zip($zip, $dest) {
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory([string]$zip, [string]$dest)
    } catch {
        Warn "  .NET unzip failed ($($_.Exception.Message)); trying tar.exe"
        & tar.exe -xf $zip -C $dest
        if ($LASTEXITCODE -ne 0) { throw "Could not extract $zip" }
    }
}

function Refresh-Path {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    $env:Path = "$machine;$user;$env:USERPROFILE\.cargo\bin"
}

# --- 1. Rust --------------------------------------------------------------
Step 'Rust toolchain'
Refresh-Path
if (Get-Command cargo -ErrorAction SilentlyContinue) {
    Ok (& cargo --version)
} else {
    $arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'aarch64' } else { 'x86_64' }
    $rustup = Join-Path $Temp 'rustup-init.exe'
    Download "https://static.rust-lang.org/rustup/dist/$arch-pc-windows-msvc/rustup-init.exe" $rustup
    & $rustup -y --default-toolchain stable --profile minimal
    if ($LASTEXITCODE -ne 0) { throw 'rustup-init failed' }
    Refresh-Path
    Ok (& cargo --version)
}

# --- 2. MSVC build tools --------------------------------------------------
Step 'MSVC C++ build tools'
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vc = $null
if (Test-Path $vswhere) {
    $vc = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
}
if ($vc) {
    Ok "found: $vc"
} else {
    Warn 'Visual Studio C++ build tools were not found (Rust needs them to link on Windows).'
    if ((Get-Command winget -ErrorAction SilentlyContinue) -and (Ask 'Install "Build Tools for Visual Studio" with winget now? (several GB)')) {
        winget install --id Microsoft.VisualStudio.2022.BuildTools -e --accept-package-agreements --accept-source-agreements `
            --override '--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended'
    } else {
        Warn 'Install them from https://visualstudio.microsoft.com/visual-cpp-build-tools/ (workload "Desktop development with C++"), then re-run this script.'
        if (-not $SkipBuild) { exit 1 }
    }
}

# --- 3. Npcap SDK ---------------------------------------------------------
Step 'Npcap SDK (for linking)'
$sdkDir = Join-Path $Root 'npcap-sdk'
$libArch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'ARM64' } else { 'x64' }
if (Test-Path (Join-Path $sdkDir "Lib\$libArch\wpcap.lib")) {
    Ok "already present in $sdkDir"
} else {
    $url = Find-NpcapFile '^npcap-sdk-([\d.]+)\.zip$' 'npcap-sdk-1.15.zip'
    $zip = Join-Path $Temp 'npcap-sdk.zip'
    Download $url $zip
    if (Test-Path $sdkDir) { Remove-Item -Recurse -Force $sdkDir }
    Expand-Zip $zip $sdkDir
    if (-not (Test-Path (Join-Path $sdkDir "Lib\$libArch\wpcap.lib"))) { throw "SDK extracted but Lib\$libArch\wpcap.lib is missing" }
    Ok "extracted to $sdkDir"
}
$env:NPCAP_SDK = $sdkDir   # build.rs picks this up (it also finds .\npcap-sdk on its own)

# --- 4. Capture driver ---------------------------------------------------
# Packetarium installs the capture driver itself on first launch if it's missing.
Step 'Capture driver'
if (Test-Path (Join-Path $env:SystemRoot 'System32\Npcap\wpcap.dll')) { Ok 'installed' } else { Ok 'not installed yet - Packetarium offers to set it up when it starts' }

# --- 5. Build -------------------------------------------------------------
if ($SkipBuild) { Step 'Done (build skipped)'; exit 0 }

Step 'Building Packetarium (release)'
& cargo build --release
if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
$bin = Join-Path $Root 'target\release\packetarium.exe'
Ok "built $bin"

Write-Host ''
Write-Host 'Run it:' -ForegroundColor Cyan
Write-Host "  $bin   (it asks for administrator rights; live capture usually needs them)"

if ($Run) {
    Start-Process -FilePath $bin -WorkingDirectory $Root
}
