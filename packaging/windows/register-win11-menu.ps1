param(
    [string]$BinDir = ""
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($BinDir)) {
    $candidates = @()
    if (-not [string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
        $candidates += (Join-Path $env:CARGO_TARGET_DIR "release")
        $candidates += (Join-Path $env:CARGO_TARGET_DIR "debug")
    }
    $repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
    $cargoCmd = Get-Command cargo -ErrorAction SilentlyContinue
    if ($cargoCmd) {
        Push-Location $repoRoot
        try {
            $metaRaw = & $cargoCmd.Source metadata --no-deps --format-version 1 2>$null
            if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($metaRaw)) {
                $meta = $metaRaw | ConvertFrom-Json
                if (-not [string]::IsNullOrWhiteSpace($meta.target_directory)) {
                    $candidates += (Join-Path $meta.target_directory "release")
                    $candidates += (Join-Path $meta.target_directory "debug")
                }
            }
        } catch {} finally {
            Pop-Location
        }
    }
    $candidates += (Join-Path $repoRoot "target\release")
    $candidates += (Join-Path $repoRoot "target\debug")

    $candidates = $candidates | Select-Object -Unique
    $resolved = $candidates | Where-Object { Test-Path (Join-Path $_ "zenshare_shell_ext.dll") } | Select-Object -First 1
    if ($resolved) {
        $BinDir = $resolved
    } else {
        $BinDir = $candidates[0]
    }
}

$BinDir = (Resolve-Path $BinDir).Path
$DllPath = Join-Path $BinDir "zenshare_shell_ext.dll"
$AppExe = Join-Path $BinDir "ZenShare.exe"

if (-not (Test-Path $DllPath) -or -not (Test-Path $AppExe)) {
    throw "Missing build artifacts in $BinDir. Run 'cargo build --workspace' or 'cargo build --release --workspace' first."
}

$devMode = $false
try {
    $unlock = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock" -ErrorAction SilentlyContinue
    if ($unlock -and $unlock.AllowDevelopmentWithoutDevLicense -eq 1) {
        $devMode = $true
    }
} catch {}

$manifestSrc = Join-Path $PSScriptRoot "AppxManifest.xml"
$iconSrc = Join-Path $PSScriptRoot "app-icon.png"

if ($devMode) {
    $stage = Join-Path $env:LOCALAPPDATA "zenshare\win11-sparse-pkg"
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    Copy-Item $manifestSrc (Join-Path $stage "AppxManifest.xml") -Force
    Copy-Item $iconSrc (Join-Path $stage "app-icon.png") -Force

    Get-AppxPackage -Name "ZenShare.WindowsContextMenu" -ErrorAction SilentlyContinue | Remove-AppxPackage -ErrorAction SilentlyContinue
    Add-AppxPackage -Register (Join-Path $stage "AppxManifest.xml") -ExternalLocation $BinDir
    Write-Host "Windows 11 top-level Explorer context menu registered (Developer Mode loose manifest) for $BinDir"
    exit 0
}

$makeappx = Get-Command makeappx.exe -ErrorAction SilentlyContinue
$signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
if (-not $makeappx -or -not $signtool) {
    $kitRoot = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
    if (Test-Path $kitRoot) {
        $latest = Get-ChildItem $kitRoot -Directory | Sort-Object Name -Descending | Select-Object -First 1
        if ($latest) {
            $archDir = Join-Path $latest.FullName "x64"
            if (Test-Path (Join-Path $archDir "makeappx.exe")) { $makeappx = Join-Path $archDir "makeappx.exe" }
            if (Test-Path (Join-Path $archDir "signtool.exe")) { $signtool = Join-Path $archDir "signtool.exe" }
        }
    }
}

if (-not $makeappx -or -not $signtool) {
    throw "Developer Mode is disabled and Windows SDK tools (makeappx.exe, signtool.exe) were not found. Enable Windows Developer Mode or use 'zenshare context-menu install'."
}

$stage = Join-Path $env:TEMP "zenshare-sparse-pkg"
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $stage | Out-Null
Copy-Item $manifestSrc (Join-Path $stage "AppxManifest.xml")
Copy-Item $iconSrc (Join-Path $stage "app-icon.png")

$msixPath = Join-Path $env:TEMP "ZenShareContextMenu.msix"
Remove-Item -Force $msixPath -ErrorAction SilentlyContinue
& $makeappx pack /d $stage /p $msixPath /nv | Out-Host

$cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq "CN=ZenShare Dev" } | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type Custom -Subject "CN=ZenShare Dev" -KeyUsage DigitalSignature -FriendlyName "ZenShare Dev Context Menu" -CertStoreLocation "Cert:\CurrentUser\My" -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3", "2.5.29.19={text}")
}
Write-Host "Ensure certificate CN=ZenShare Dev is trusted in LocalMachine\TrustedPeople or CurrentUser\TrustedPeople before Add-AppxPackage if required."
$pfx = Join-Path $env:TEMP "zenshare-dev.pfx"
$pwd = ConvertTo-SecureString -String "zenshare-dev" -Force -AsPlainText
Export-PfxCertificate -Cert $cert -FilePath $pfx -Password $pwd | Out-Null
& $signtool sign /fd SHA256 /f $pfx /p "zenshare-dev" $msixPath | Out-Host

Get-AppxPackage -Name "ZenShare.WindowsContextMenu" -ErrorAction SilentlyContinue | Remove-AppxPackage -ErrorAction SilentlyContinue
Add-AppxPackage -Path $msixPath -ExternalLocation $BinDir
Write-Host "Windows 11 top-level Explorer context menu registered (signed MSIX) for $BinDir"
