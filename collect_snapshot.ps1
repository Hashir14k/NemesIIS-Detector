<#
.SYNOPSIS
  Collect a read-only .NET Framework version snapshot for the NemesIIS
  (CVE-2026-142748) detector.

.DESCRIPTION
  Reads installed .NET Framework build numbers from the registry and writes
  a JSON snapshot that `nemesiis-detect host --snapshot` can evaluate on any
  machine. Also records whether IIS and the ASP.NET feature appear present,
  as context for triage. This script only reads; it changes nothing.

.EXAMPLE
  .\collect_snapshot.ps1 -OutFile .\WEB01.json
#>
param(
    [string]$OutFile = ".\nemesiis_snapshot.json"
)

$ErrorActionPreference = "Stop"

function Get-NetVersion($path) {
    try {
        $v = (Get-ItemProperty -Path $path -ErrorAction Stop).Version
        if ($v) { return [string]$v }
    } catch { }
    return $null
}

$records = @()
$v4 = Get-NetVersion "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full"
if ($v4) {
    $records += [pscustomobject]@{
        key     = "SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full"
        version = $v4
    }
}
$v35 = Get-NetVersion "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5"
if ($v35) {
    $records += [pscustomobject]@{
        key     = "SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5"
        version = $v35
    }
}

# Context only: is IIS / ASP.NET present? (Best-effort, read-only.)
$iisPresent = Test-Path "HKLM:\SOFTWARE\Microsoft\InetStp"

$snapshot = [pscustomobject]@{
    host             = $env:COMPUTERNAME
    collected_utc    = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    iis_present      = [bool]$iisPresent
    dotnet_versions  = $records
}

$snapshot | ConvertTo-Json -Depth 5 | Out-File -FilePath $OutFile -Encoding utf8
Write-Host "Wrote snapshot to $OutFile"
