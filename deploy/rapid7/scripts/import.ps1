<#
.SYNOPSIS
Imports the compiled detection rules into Rapid7 InsightIDR (SIEM).

.DESCRIPTION
The API key is read from the environment variable RAPID7_API_KEY. It is never
printed and is not a parameter, because parameters end up in the history.

Works with Windows PowerShell 5.1 and PowerShell 7.

.EXAMPLE
./import.ps1 -Region eu -WhatIf
Checks everything and sends nothing.

.EXAMPLE
./import.ps1 -Region eu
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    # A fixed list, so that the key can only go to Rapid7 hosts.
    [Parameter(Mandatory)]
    [ValidateSet('us', 'us2', 'us3', 'ca', 'eu', 'au', 'ap', 'aps2', 'me1')]
    [string] $Region,

    [string] $File
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not $File) {
    $File = Join-Path $PSScriptRoot '../../../compiled/rapid7/import_rules.json'
}
if (-not (Test-Path -LiteralPath $File -PathType Leaf)) {
    throw "$File is missing. Run: syscadence compile --target rapid7 --out compiled"
}
$text = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $File).ProviderPath)
$rules = @(($text | ConvertFrom-Json).rules)
if ($rules.Count -eq 0) { throw "$File holds no rules" }

if (-not $env:RAPID7_API_KEY) { throw 'RAPID7_API_KEY is not set' }
if ($env:RAPID7_API_KEY -notmatch '\A[A-Za-z0-9._-]+\z') {
    throw 'RAPID7_API_KEY has characters that do not belong in a key'
}

$uri = 'https://{0}.api.insight.rapid7.com/idr/v1/rules/import' -f $Region.ToLowerInvariant()
Write-Output ('{0} rules from {1}' -f $rules.Count, $File)
Write-Output ('to {0}' -f $uri)
if (-not $PSCmdlet.ShouldProcess($uri, 'Import detection rules')) { return }

# Windows PowerShell 5.1 may still start with an older TLS version.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$request = @{
    Method             = 'Post'
    Uri                = $uri
    Headers            = @{ 'X-Api-Key' = $env:RAPID7_API_KEY; 'Accept-version' = 'strong-force-preview' }
    ContentType        = 'application/json; charset=utf-8'
    Body               = [Text.Encoding]::UTF8.GetBytes($text)
    MaximumRedirection = 0
    TimeoutSec         = 60
    UseBasicParsing    = $true
}
try {
    $response = Invoke-WebRequest @request
}
catch {
    # Inside switch, $_ is the status and no longer the error.
    $failure = $_.Exception
    $status = 0
    if ($failure.PSObject.Properties['Response'] -and $failure.Response) {
        $status = [int] $failure.Response.StatusCode
    }
    switch ($status) {
        { $_ -in 401, 403 } { throw "HTTP ${status}: the key is not valid for this region or lacks permission" }
        429 { throw 'HTTP 429: too many requests, try again in a minute' }
        0 { throw "The request failed: $($failure.Message)" }
        default { throw "HTTP ${status}: the import was refused" }
    }
}
Write-Output $response.Content
Write-Output 'Accepted. SUCCESS means a new rule. DUPLICATE means that the rule was there before.'
