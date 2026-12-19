<#
.SYNOPSIS
  Uruchamia zbudowany nexora-scan.exe na koncie lokalnego użytkownika bez grupy Administratorzy.
.DESCRIPTION
  Do użycia na maszynie CI, gdzie można założyć konto. Tworzy użytkownika, nadaje mu odczyt
  pliku exe, uruchamia `--verify-runtime` (test zapisu w %APPDATA% i Dokumentach, raport tokenu)
  i sprawdza, że proces nie miał podniesionych uprawnień. Na koniec usuwa konto i jego profil.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Executable)
$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path $Executable).Path
$name = 'nexora-user-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
$plain = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 24 | ForEach-Object { [char]$_ }) + 'aA1!'
$secure = ConvertTo-SecureString $plain -AsPlainText -Force
$work = Join-Path $env:SystemDrive ("nexora-su-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    New-LocalUser -Name $name -Password $secure -AccountNeverExpires | Out-Null
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $name   # Users
    $admins = Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.Name -like "*\$name" }
    if ($admins) { throw 'Konto próbne jest administratorem.' }
    $bin = Join-Path $work 'bin'
    New-Item -ItemType Directory -Path $bin | Out-Null
    Copy-Item $exe (Join-Path $bin 'nexora-scan.exe')
    icacls $work /grant "${name}:(OI)(CI)RX" | Out-Null
    $out = Join-Path $work 'out'
    New-Item -ItemType Directory -Path $out | Out-Null
    icacls $out /grant "${name}:(OI)(CI)M" | Out-Null
    $cred = New-Object System.Management.Automation.PSCredential($name, $secure)
    $target = Join-Path $out 'runtime'
    $p = Start-Process -FilePath (Join-Path $bin 'nexora-scan.exe') `
        -ArgumentList '--verify-runtime', '--out', "`"$target`"" `
        -Credential $cred -LoadUserProfile -Environment @{ APPDATA = "$env:SystemDrive\Users\$name\AppData\Roaming"; USERPROFILE = "$env:SystemDrive\Users\$name" } -WorkingDirectory $bin -Wait -PassThru -WindowStyle Hidden
    $err = Join-Path $target 'error.txt'
    if (Test-Path $err) { Write-Host "Przyczyna: $(Get-Content $err -Raw)" }
    if ($p.ExitCode -ne 0) { throw "Program zakończył się kodem $($p.ExitCode) na koncie zwykłego użytkownika." }
    $report = Get-Content (Join-Path $target 'runtime.json') -Raw | ConvertFrom-Json
    if ($report.access.elevated -ne $false) { throw 'Proces miał podniesiony token.' }
    if (-not $report.access.appdata_roundtrip -or -not $report.access.documents_roundtrip) { throw 'Brak zapisu w AppData albo w Dokumentach.' }
    if (-not $report.access.exe_dir_untouched) { throw 'Program zmienił folder z exe.' }
    Write-Host "Konto zwykłego użytkownika: OK ($name)"
}
finally {
    Remove-LocalUser -Name $name -ErrorAction SilentlyContinue
    $profile = Join-Path $env:SystemDrive "Users\$name"
    Remove-Item -Recurse -Force $profile -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
