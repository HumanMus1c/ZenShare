param(
    [string]$BinDir = (Join-Path $PSScriptRoot "..\..\target\release")
)

$ErrorActionPreference = "Stop"
$BinDir = (Resolve-Path $BinDir).Path
$DllPath = Join-Path $BinDir "zenshare_shell_ext.dll"
$SendExe = Join-Path $BinDir "zenshare-send.exe"
$DesktopExe = Join-Path $BinDir "zenshare-desktop.exe"

if (-not (Test-Path $DllPath) -or -not (Test-Path $SendExe) -or -not (Test-Path $DesktopExe)) {
    throw "Missing build artifacts in $BinDir. Run 'cargo build --release --workspace' first."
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
    throw "Windows SDK tools (makeappx.exe, signtool.exe) were not found. Classic HKCU menu remains usable via 'zenshare context-menu install'."
}

$stage = Join-Path $env:TEMP "zenshare-sparse-pkg"
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $stage | Out-Null
Copy-Item (Join-Path $PSScriptRoot "AppxManifest.xml") (Join-Path $stage "AppxManifest.xml")
Copy-Item (Join-Path $PSScriptRoot "..\..\crates\zenshare-ui\assets\app-icon.png") (Join-Path $stage "app-icon.png")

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

Add-AppxPackage -Path $msixPath -ExternalLocation $BinDir
Write-Host "Windows 11 top-level Explorer context menu registered for $BinDir"
