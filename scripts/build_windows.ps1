<#
.SYNOPSIS
    Builds standalone Windows executables for WarpLane:
      - dist\WarpLane-Server.exe  (PyInstaller one-file bundle: CLI + Tkinter GUI + Web Dashboard + embedded senders)
      - dist\WarpLane-Sender.exe  (Native .NET Framework 4.x compiled C# CLI / Interactive sender, ~35 KB)
      - dist\SHA256SUMS.txt
#>
param(
    [switch]$SkipServer,
    [switch]$SkipSender
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$DistDir = Join-Path $RepoRoot "dist"
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

# 1. Compile WarpLane-Sender.exe via built-in .NET Framework csc.exe
if (-not $SkipSender) {
    $csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    if (-not (Test-Path $csc)) {
        $csc = "C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe"
    }
    if (-not (Test-Path $csc)) {
        throw "Could not find .NET Framework 4.x csc.exe"
    }
    $csSrc = Join-Path $RepoRoot "src\warplane\WarpLaneSender.cs"
    $senderOut = Join-Path $DistDir "WarpLane-Sender.exe"
    Write-Host "[1/3] Compiling WarpLane-Sender.exe (Native WinForms Dark GUI + CLI)..." -ForegroundColor Cyan
    & $csc /nologo /optimize+ /platform:anycpu /target:exe /r:System.Windows.Forms.dll /r:System.Drawing.dll "/out:$senderOut" $csSrc
    if ($LASTEXITCODE -ne 0) { throw "csc.exe failed with exit code $LASTEXITCODE" }
    $szKB = [math]::Round((Get-Item $senderOut).Length / 1KB, 1)
    Write-Host "      Built $senderOut ($szKB KB)" -ForegroundColor Green
}

# 2. Build WarpLane-Server.exe via PyInstaller in isolated .venv
if (-not $SkipServer) {
    Write-Host "[2/3] Building WarpLane-Server.exe via PyInstaller..." -ForegroundColor Cyan
    $venvDir = Join-Path $RepoRoot ".venv"
    $venvPy = Join-Path $venvDir "Scripts\python.exe"
    if (-not (Test-Path $venvPy)) {
        python -m venv $venvDir
    }
    & $venvPy -m pip install --quiet --upgrade pip
    & $venvPy -m pip install --quiet pyinstaller cryptography
    & $venvPy -m pip install --quiet --no-deps -e $RepoRoot

    $entry = Join-Path $RepoRoot "src\warplane\__main__.py"
    $psAsset = Join-Path $RepoRoot "src\warplane\send.ps1"
    $pyAsset = Join-Path $RepoRoot "src\warplane\send.py"
    $buildTmp = Join-Path $RepoRoot "build"

    & $venvPy -m PyInstaller `
        --noconfirm `
        --clean `
        --onefile `
        --name "WarpLane-Server" `
        --distpath $DistDir `
        --workpath $buildTmp `
        --specpath $buildTmp `
        --paths (Join-Path $RepoRoot "src") `
        --add-data "$psAsset;warplane" `
        --add-data "$pyAsset;warplane" `
        --hidden-import "warplane.server" `
        --hidden-import "warplane.gui" `
        --hidden-import "warplane.send" `
        --hidden-import "warplane.nat" `
        --hidden-import "warplane.tls_util" `
        --hidden-import "warplane.invite" `
        --collect-submodules "cryptography" `
        $entry
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed with exit code $LASTEXITCODE" }

    $serverOut = Join-Path $DistDir "WarpLane-Server.exe"
    $szMB = [math]::Round((Get-Item $serverOut).Length / 1MB, 2)
    Write-Host "      Built $serverOut ($szMB MB)" -ForegroundColor Green
}

# 3. Generate SHA256SUMS.txt
Write-Host "[3/3] Generating dist\SHA256SUMS.txt..." -ForegroundColor Cyan
$sumsFile = Join-Path $DistDir "SHA256SUMS.txt"
$lines = @()
Get-ChildItem $DistDir -Filter "*.exe" | Sort-Object Name | ForEach-Object {
    $h = (Get-FileHash -Algorithm SHA256 -Path $_.FullName).Hash.ToLower()
    $lines += "$h  $($_.Name)"
}
$lines -join "`n" | Set-Content -Path $sumsFile -Encoding ascii
Get-Content $sumsFile
Write-Host "Build complete!" -ForegroundColor Green
