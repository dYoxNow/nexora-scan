<#
.SYNOPSIS
  Buduje pakiet MSIX z gotowego nexora-scan.exe. Nie wymaga uprawnień administratora.
.DESCRIPTION
  Wartości tożsamości pochodzą z Partner Center (Product identity) i są parametrami, nie są
  zapisane w repozytorium. Store podpisuje pakiet sam. Podpis testowy (-TestSign) służy tylko
  do lokalnych prób i używa certyfikatu z magazynu bieżącego użytkownika.
.EXAMPLE
  pwsh scripts/package-msix.ps1 -Executable target/release/nexora-scan.exe `
    -IdentityName 'Wydawca.NexoraScan' -Publisher 'CN=...' -PublisherDisplayName 'Wydawca' -Version 3.5.0.0
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$IdentityName,
    [Parameter(Mandatory)][string]$Publisher,
    [Parameter(Mandatory)][string]$PublisherDisplayName,
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+\.\d+$')][string]$Version,
    [string]$Output = 'dist/nexora-scan.msix',
    [switch]$TestSign
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Resolve-Path $Executable
$stage = Join-Path ([IO.Path]::GetTempPath()) ("nexora-msix-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path "$stage/Assets" | Out-Null
try {
    Copy-Item $exe "$stage/nexora-scan.exe"
    foreach ($legal in 'LICENSE', 'readme.md') {
        $p = Join-Path $root $legal
        if (Test-Path $p) { Copy-Item $p $stage }
    }
    $manifest = Get-Content (Join-Path $root 'packaging/AppxManifest.xml') -Raw -Encoding UTF8
    $values = @{
        '{{IDENTITY_NAME}}'           = $IdentityName
        '{{PUBLISHER}}'               = $Publisher
        '{{PUBLISHER_DISPLAY_NAME}}'  = $PublisherDisplayName
        '{{VERSION}}'                 = $Version
    }
    foreach ($k in $values.Keys) {
        $manifest = $manifest.Replace($k, [Security.SecurityElement]::Escape($values[$k]))
    }
    if ($manifest -match '\{\{') { throw 'Manifest ma niewypełnione znaczniki.' }
    Set-Content "$stage/AppxManifest.xml" $manifest -Encoding UTF8

    # Logotypy z ikony programu.
    Add-Type -AssemblyName System.Drawing
    $icon = [System.Drawing.Icon]::ExtractAssociatedIcon($exe.Path)
    $sizes = @{
        'StoreLogo.png' = @(50, 50); 'Square44x44Logo.png' = @(44, 44)
        'Square150x150Logo.png' = @(150, 150); 'Wide310x150Logo.png' = @(310, 150)
    }
    foreach ($name in $sizes.Keys) {
        $w, $h = $sizes[$name]
        $bmp = New-Object System.Drawing.Bitmap $w, $h
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.Clear([System.Drawing.Color]::Transparent)
        $side = [Math]::Min($w, $h)
        $g.DrawImage($icon.ToBitmap(), [int](($w - $side) / 2), 0, $side, $side)
        $g.Dispose()
        $bmp.Save("$stage/Assets/$name", [System.Drawing.Imaging.ImageFormat]::Png)
        $bmp.Dispose()
    }

    $out = Join-Path $root $Output
    New-Item -ItemType Directory -Force (Split-Path $out) | Out-Null
    if (Test-Path $out) { Remove-Item $out }
    $makeappx = Get-Command makeappx.exe -ErrorAction SilentlyContinue
    if (-not $makeappx) {
        $kit = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\makeappx.exe" -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | Select-Object -First 1
        if (-not $kit) { throw 'Brak makeappx.exe (Windows SDK).' }
        $makeappx = $kit.FullName
    } else { $makeappx = $makeappx.Source }
    & $makeappx pack /d $stage /p $out /o
    if ($LASTEXITCODE -ne 0) { throw "makeappx zakończył się kodem $LASTEXITCODE." }

    if ($TestSign) {
        $cert = New-SelfSignedCertificate -Type Custom -Subject $Publisher -KeyUsage DigitalSignature `
            -FriendlyName 'Nexora Scan (próba)' -CertStoreLocation 'Cert:\CurrentUser\My' `
            -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}')
        $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | Select-Object -First 1
        if (-not $signtool) { throw 'Brak signtool.exe (Windows SDK).' }
        & $signtool.FullName sign /fd SHA256 /sha1 $cert.Thumbprint $out
        if ($LASTEXITCODE -ne 0) { throw "signtool zakończył się kodem $LASTEXITCODE." }
        Write-Host 'Podpisano certyfikatem próbnym. Do instalacji zaufaj mu w magazynie użytkownika.'
    }
    Write-Host "Pakiet: $out"
}
finally {
    Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
}
