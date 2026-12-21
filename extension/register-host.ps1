<#
.SYNOPSIS
Lets Chrome, Edge, Brave, Chromium and Firefox start Argus.exe for the Argus extension.

.DESCRIPTION
Browsers start a native messaging host only if the current user's registry names its
manifest. This writes two manifests to %LOCALAPPDATA%\Argus\browser and points the
browsers' keys under HKCU at them. Nothing needs administrator rights.

.PARAMETER Argus
Argus.exe to start. By default the installed copy in Program Files.

.PARAMETER Remove
Removes the keys and the manifests again.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File extension\register-host.ps1

.EXAMPLE
powershell -ExecutionPolicy Bypass -File extension\register-host.ps1 -Argus C:\proj\argus\target\release\argus-gui.exe
#>
param(
    [string]$Argus = (Join-Path $env:ProgramFiles 'Argus\Argus.exe'),
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'

$name = 'argus.browser'
# The id that the key in manifest.json gives the extension in Chromium browsers.
$chromiumOrigin = 'chrome-extension://jeemkeomifchlmkidbpoabilmknopjmm/'
$firefoxId = 'browser@argus.local'
$folder = Join-Path $env:LOCALAPPDATA 'Argus\browser'
$chromiumManifest = Join-Path $folder 'chromium.json'
$firefoxManifest = Join-Path $folder 'firefox.json'

$chromiumKeys = @(
    'HKCU:\Software\Google\Chrome\NativeMessagingHosts',
    'HKCU:\Software\Microsoft\Edge\NativeMessagingHosts',
    'HKCU:\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts',
    'HKCU:\Software\Chromium\NativeMessagingHosts'
)
$firefoxKeys = @('HKCU:\Software\Mozilla\NativeMessagingHosts')

if ($Remove) {
    foreach ($key in $chromiumKeys + $firefoxKeys) {
        $path = Join-Path $key $name
        if (Test-Path $path) { Remove-Item -Path $path -Recurse }
    }
    foreach ($file in $chromiumManifest, $firefoxManifest) {
        if (Test-Path $file) { Remove-Item -Path $file }
    }
    Write-Output 'Argus is no longer registered with the browsers.'
    return
}

if (-not (Test-Path $Argus -PathType Leaf)) {
    throw "Argus.exe was not found at $Argus. Install Argus, or pass -Argus with the path to it."
}
$Argus = (Resolve-Path $Argus).Path

New-Item -ItemType Directory -Force -Path $folder | Out-Null
# Browsers read the manifests as UTF-8 without a byte order mark.
$utf8 = New-Object System.Text.UTF8Encoding $false
$chromium = [ordered]@{
    name = $name
    description = 'Argus'
    path = $Argus
    type = 'stdio'
    allowed_origins = @($chromiumOrigin)
}
$firefox = [ordered]@{
    name = $name
    description = 'Argus'
    path = $Argus
    type = 'stdio'
    allowed_extensions = @($firefoxId)
}
[System.IO.File]::WriteAllText($chromiumManifest, ($chromium | ConvertTo-Json), $utf8)
[System.IO.File]::WriteAllText($firefoxManifest, ($firefox | ConvertTo-Json), $utf8)

foreach ($key in $chromiumKeys) {
    $path = Join-Path $key $name
    New-Item -Path $path -Force | Out-Null
    Set-Item -Path $path -Value $chromiumManifest
}
foreach ($key in $firefoxKeys) {
    $path = Join-Path $key $name
    New-Item -Path $path -Force | Out-Null
    Set-Item -Path $path -Value $firefoxManifest
}
Write-Output "Browsers now start $Argus for the Argus extension."
