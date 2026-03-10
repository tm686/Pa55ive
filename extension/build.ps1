# Pa55ive - Extension Build Script (Windows PowerShell)
# ─────────────────────────────────────────────────────────────────────────────
# Requirements: JDK 17+ in PATH  →  https://adoptium.net
# Usage:  powershell -ExecutionPolicy Bypass -File build.ps1
# ─────────────────────────────────────────────────────────────────────────────

$ErrorActionPreference = "Stop"
$ScriptDir  = Split-Path -Parent $MyInvocation.MyCommand.Path
$LibsDir    = "$ScriptDir\libs"
$SrcDir     = "$ScriptDir\src\main\java"
$BuildDir   = "$ScriptDir\build"
$JarOut     = "$ScriptDir\Pa55ive.jar"
$ManifestF  = "$ScriptDir\manifest.mf"

$MontoyaVersion = "2026.2"
$MontoyaJar     = "$LibsDir\montoya-api-$MontoyaVersion.jar"
$MontoyaUrl     = "https://repo1.maven.org/maven2/net/portswigger/burp/extensions/montoya-api/$MontoyaVersion/montoya-api-$MontoyaVersion.jar"

function Write-Pa5 { param([string]$Msg) Write-Host "[Pa55ive] $Msg" -ForegroundColor Green  }
function Fail      { param([string]$Msg) Write-Host "[Pa55ive] ERROR: $Msg" -ForegroundColor Red; Read-Host "Press Enter to exit"; exit 1 }

# ── Prerequisites ─────────────────────────────────────────────────────────────
if (-not (Get-Command javac -ErrorAction SilentlyContinue)) {
    Fail "javac not found.`nInstall JDK 17+ from https://adoptium.net and add it to PATH."
}
if (-not (Get-Command jar -ErrorAction SilentlyContinue)) {
    Fail "jar not found.  Make sure the JDK bin directory is in your PATH."
}
$javaVer = (& javac -version 2>&1) -replace 'javac ', ''
$javaMajor = [int](($javaVer -split '[\._]')[0])
if ($javaMajor -lt 17) {
    Fail "JDK $javaVer is too old. Pa55ive requires JDK 17+.`nInstall from https://adoptium.net"
}
Write-Pa5 "javac $javaVer"

# ── Download Montoya API JAR (first run only) ─────────────────────────────────
New-Item -ItemType Directory -Force -Path $LibsDir | Out-Null
if (-not (Test-Path $MontoyaJar)) {
    Write-Pa5 "Downloading Montoya API $MontoyaVersion ..."
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $MontoyaUrl -OutFile $MontoyaJar -UseBasicParsing
        Write-Pa5 "Downloaded: montoya-api-$MontoyaVersion.jar"
    } catch {
        Fail "Download failed. Check your internet connection.`nURL: $MontoyaUrl"
    }
} else {
    Write-Pa5 "Montoya API already present."
}

# ── Compile ────────────────────────────────────────────────────────────────────
if (Test-Path $BuildDir) { Remove-Item -Recurse -Force $BuildDir }
New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null

Write-Pa5 "Compiling Java sources ..."
$SourceFiles = Get-ChildItem -Path $SrcDir -Filter "*.java" -Recurse |
               Select-Object -ExpandProperty FullName

# Write source list to a temp file (avoids command-line length limits)
$TempList = [System.IO.Path]::GetTempFileName()
try {
    $SourceFiles | Set-Content -Path $TempList -Encoding UTF8
    & javac -source 17 -target 17 -cp $MontoyaJar -d $BuildDir "@$TempList"
    if ($LASTEXITCODE -ne 0) { Fail "Compilation failed." }
} finally {
    Remove-Item $TempList -ErrorAction SilentlyContinue
}
Write-Pa5 "Compilation successful."

# ── Package ────────────────────────────────────────────────────────────────────
Write-Pa5 "Packaging Pa55ive.jar ..."
& jar cfm $JarOut $ManifestF -C $BuildDir .
if ($LASTEXITCODE -ne 0) { Fail "Packaging failed." }

Write-Pa5 "Build complete: Pa55ive.jar"
Write-Host ""
Write-Host "  Load Pa55ive.jar in Burp Suite:"
Write-Host "  Extensions -> Add -> Java -> Select Pa55ive.jar"
Write-Host ""
Write-Host "  Make sure the backend is running first:"
Write-Host "  Double-click start.bat (or run start.ps1)"
Write-Host ""
