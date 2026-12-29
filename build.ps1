# build.ps1 - SleepAnywhere build / verify / install / package
#
#   .\build.ps1              build + verify
#   .\build.ps1 -Install     build + verify + copy into the game's plugins folder
#                            (skipped automatically while the game is running)
#   .\build.ps1 -Package     build + verify + release zip in .\release\
#   .\build.ps1 -Install -Package
#
# zig caches aggressively and can serve stale objects; this script always
# clears the cache first, then verifies that the expected strings ended up
# in the binary. If verification prints a FAIL, do not trust the DLL.

param(
    [switch]$Install,
    [switch]$Package,
    [string]$Version = "1.0.0"
)

$ErrorActionPreference = "Continue"
Set-Location $PSScriptRoot

$zig = Get-ChildItem "zig-windows-x86_64-*" -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $zig) {
    Write-Output "ERROR: zig toolchain not found. Download zig 0.14.0 and extract it here as zig-windows-x86_64-0.14.0"
    exit 1
}

# --- clean the caches (stale-cache protection) ---
foreach ($c in @(".zig-cache", "zig-cache", "$env:LOCALAPPDATA\zig")) {
    if (Test-Path $c) { Remove-Item -Recurse -Force $c }
}
Remove-Item SleepAnywhere.dll -Force -ErrorAction SilentlyContinue

# --- build ---
Write-Output "building..."
$out = & "$($zig.FullName)\zig.exe" c++ -shared -O2 -o SleepAnywhere.dll main.cpp 2>&1
$errors = $out | Select-String -Pattern "error" | Select-Object -First 8
if ($errors) {
    $errors | ForEach-Object { Write-Output $_.Line }
    Write-Output "BUILD FAILED"
    exit 1
}
if (-not (Test-Path SleepAnywhere.dll)) {
    Write-Output "BUILD FAILED (no output dll)"
    exit 1
}

# --- verify the strings that must exist in the binary ---
$bytes = [System.IO.File]::ReadAllBytes("$PSScriptRoot\SleepAnywhere.dll")
$txt = [System.Text.Encoding]::ASCII.GetString($bytes)
$size = (Get-Item SleepAnywhere.dll).Length
Write-Output "built SleepAnywhere.dll ($size bytes)"

$checks = @(
    @("scan results",          "scan-resolution log line"),
    @("You can rest - press F8", "rest-ready hint text"),
    @("You cannot rest yet",   "denial hint text"),
    @("rest screen opened",    "rest confirmation log")
)
$failed = $false
foreach ($c in $checks) {
    $ok = $txt.Contains($c[0])
    Write-Output ("  [{0}] {1}" -f ($(if ($ok) {"ok  "} else {"FAIL"}), $c[1]))
    if (-not $ok) { $failed = $true }
}
if ($failed) {
    Write-Output "VERIFICATION FAILED - do not use this dll"
    exit 1
}

# --- install into the game ---
if ($Install) {
    $plugins = "D:\SteamLibrary\steamapps\common\American Truck Simulator\bin\win_x64\plugins"
    if (Get-Process amtrucks -ErrorAction SilentlyContinue) {
        Write-Output "game is running - skipping install (close it and rerun with -Install)"
    } elseif (Test-Path $plugins) {
        Copy-Item SleepAnywhere.dll "$plugins\SleepAnywhere.dll" -Force
        Copy-Item SleepAnywhere.ini  "$plugins\SleepAnywhere.ini"  -Force
        $h1 = (Get-FileHash SleepAnywhere.dll).Hash
        $h2 = (Get-FileHash "$plugins\SleepAnywhere.dll").Hash
        Write-Output ("installed: " + $(if ($h1 -eq $h2) {"yes (hash match)"} else {"HASH MISMATCH!"}))
    } else {
        Write-Output "plugins folder not found at $plugins - skipping install"
    }
}

# --- package the release zip ---
if ($Package) {
    $zip = "release\SleepAnywhere-v$Version.zip"
    Remove-Item $zip -Force -ErrorAction SilentlyContinue
    Compress-Archive -Path SleepAnywhere.dll, SleepAnywhere.ini -DestinationPath $zip
    Write-Output "packaged $zip ($((Get-Item $zip).Length) bytes)"
    Write-Output "  -> attach this to the GitHub release, users only need these two files"
}
