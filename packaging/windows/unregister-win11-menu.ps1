$pkg = Get-AppxPackage -Name "ZenShare.WindowsContextMenu" -ErrorAction SilentlyContinue
if ($pkg) {
    Remove-AppxPackage -Package $pkg.PackageFullName
    Write-Host "Removed Windows 11 ZenShare context menu sparse package."
} else {
    Write-Host "ZenShare.WindowsContextMenu package is not registered."
}
