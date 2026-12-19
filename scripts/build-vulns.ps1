<#
.SYNOPSIS
  Buduje assets/vulns.tsv z ręcznie zredagowanego pliku CSV i (opcjonalnie) katalogu
  znanych nadużyć CISA KEV. Uruchamia wydawca, nie aplikacja: aplikacja nie łączy się
  z Internetem po bazę podatności.
.PARAMETER Source
  CSV z kolumnami: vendor_regex, model_regex, version_from, version_to, cve, cvss, title_pl.
.PARAMETER Kev
  Plik known_exploited_vulnerabilities.json pobrany z CISA (opcjonalnie).
.PARAMETER Output
  Plik wynikowy (domyślnie assets/vulns.tsv).
#>
param(
    [Parameter(Mandatory)][string]$Source,
    [string]$Kev,
    [string]$Output = (Join-Path $PSScriptRoot '../assets/vulns.tsv')
)
$ErrorActionPreference = 'Stop'
$known = @{}
if ($Kev) {
    foreach ($v in (Get-Content -Raw -LiteralPath $Kev | ConvertFrom-Json).vulnerabilities) { $known[$v.cveID] = $true }
}
$lines = [System.Collections.Generic.List[string]]::new()
$lines.Add("vendor_regex`tmodel_regex`tversion_from`tversion_to`tcve`tcvss`tkev`ttitle_pl")
foreach ($row in Import-Csv -LiteralPath $Source) {
    if ($row.cve -notmatch '^CVE-\d{4}-\d{4,}$') { throw "Błędny identyfikator: $($row.cve)" }
    $score = [double]::Parse($row.cvss, [Globalization.CultureInfo]::InvariantCulture)
    if ($score -lt 0 -or $score -gt 10) { throw "CVSS poza zakresem: $($row.cve)" }
    foreach ($field in 'vendor_regex', 'model_regex', 'title_pl') {
        if ($row.$field -match "[`t`r`n]") { throw "Znak sterujący w polu $field ($($row.cve))" }
    }
    [void][regex]::new($row.vendor_regex)
    if ($row.model_regex) { [void][regex]::new($row.model_regex) }
    $kevFlag = if ($known.ContainsKey($row.cve)) { '1' } else { '0' }
    $lines.Add(($row.vendor_regex, $row.model_regex, $row.version_from, $row.version_to, $row.cve,
        $score.ToString([Globalization.CultureInfo]::InvariantCulture), $kevFlag, $row.title_pl) -join "`t")
}
[IO.File]::WriteAllText($Output, ($lines -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
Write-Host "Zapisano $($lines.Count - 1) wpisów do $Output"
