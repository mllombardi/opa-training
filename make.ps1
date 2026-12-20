<#
.SYNOPSIS
  OPA Rego training course - task runner for Windows (PowerShell 5.1 or 7+).
  Same targets as the Makefile.

.EXAMPLE
  .\make.ps1 test
  .\make.ps1 serve -Port 8282
  $env:OPA = "C:\tools\opa.exe"; .\make.ps1 ci
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('help', 'version', 'fmt', 'fmt-check', 'check', 'test', 'coverage', 'lint', 'ci',
        'bundle', 'serve', 'query', 'bench', 'capstone', 'capstone-coverage', 'clean')]
    [string]$Target = 'help',
    [int]$Port = 8181
)

$ErrorActionPreference = 'Stop'
Set-Location -Path $PSScriptRoot

$Opa = if ($env:OPA) { $env:OPA } else { 'opa' }
$Regal = if ($env:REGAL) { $env:REGAL } else { 'regal' }

if (-not (Get-Command $Opa -ErrorAction SilentlyContinue)) {
    Write-Error "OPA not found. Install it with: winget install --id open-policy-agent.opa -e  (or set `$env:OPA to the full path of opa.exe)"
}

function Invoke-Opa {
    # Runs opa with the given arguments and stops on a non-zero exit code.
    & $Opa @args
    if ($LASTEXITCODE -ne 0) { throw "opa $($args -join ' ') failed (exit $LASTEXITCODE)" }
}

$Modules = Get-ChildItem -Directory modules | Where-Object Name -like '0*' | Sort-Object Name |
    ForEach-Object { "modules/$($_.Name)" }
$Solutions = Get-ChildItem -Directory solutions | Where-Object Name -like '0*' | Sort-Object Name |
    ForEach-Object { "solutions/$($_.Name)" }
$TestDirs = @($Modules | Where-Object { $_ -ne 'modules/07-production' }) +
    @('modules/07-production/conftest') + @($Solutions) + @('capstone/solution')

$Help = [ordered]@{
    'version'           = 'Print OPA version (needs Rego v1, OPA 1.0+)'
    'fmt'               = 'Format all Rego files in place'
    'fmt-check'         = 'Fail if any Rego file needs formatting'
    'check'             = 'Strict static checks on every folder'
    'test'              = 'Run all module, solution and capstone-solution tests'
    'coverage'          = 'Require 100% coverage in every test folder'
    'lint'              = 'Lint with Regal, if installed'
    'ci'                = 'Everything CI runs'
    'bundle'            = 'Build the Module 7 bundle'
    'serve'             = 'Serve the bundle on localhost (Ctrl+C to stop)'
    'query'             = 'Query a running server (run serve in another window)'
    'bench'             = 'Benchmark the Module 3 RBAC decision'
    'capstone'          = 'Run the acceptance tests against YOUR capstone/starter policy'
    'capstone-coverage' = 'Coverage for your capstone policy'
    'clean'             = 'Remove build output'
}

function Invoke-Target([string]$Name) {
    switch ($Name) {
        'help' {
            Write-Host 'Usage: .\make.ps1 <target>'
            foreach ($k in $Help.Keys) { Write-Host ('  {0,-18} {1}' -f $k, $Help[$k]) }
        }
        'version' { Invoke-Opa version }
        'fmt' { Invoke-Opa fmt -w . }
        'fmt-check' { Invoke-Opa fmt --fail --list . }
        'check' {
            foreach ($d in $TestDirs + @('modules/07-production/bundle', 'capstone/starter')) {
                Write-Host "check $d"
                Invoke-Opa check --strict --ignore inputs $d
            }
        }
        'test' {
            foreach ($d in $TestDirs) {
                Write-Host "== $d"
                Invoke-Opa test --ignore inputs $d
            }
        }
        'coverage' {
            foreach ($d in $TestDirs) {
                Write-Host "== $d"
                & $Opa test --ignore inputs --coverage --threshold 100 $d | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "coverage below 100% in $d" }
            }
            Write-Host 'coverage OK'
        }
        'lint' {
            if (-not (Get-Command $Regal -ErrorAction SilentlyContinue)) {
                Write-Host 'Regal not installed; skipping (see README)'
                return
            }
            & $Regal lint modules solutions capstone/solution
            if ($LASTEXITCODE -ne 0) { throw 'regal lint failed' }
        }
        'ci' { foreach ($t in 'fmt-check', 'check', 'test', 'coverage') { Invoke-Target $t } }
        'bundle' { Invoke-Opa build -b modules/07-production/bundle -o bundle.tar.gz }
        'serve' {
            Invoke-Target 'bundle'
            Invoke-Opa run --server --addr "127.0.0.1:$Port" bundle.tar.gz
        }
        'query' {
            # Invoke-RestMethod avoids the quoting problems of curl in PowerShell.
            $body = @{
                input = @{
                    method = 'GET'
                    path   = @('finance', 'salary', 'alice')
                    user   = @{ name = 'alice' }
                }
            } | ConvertTo-Json -Depth 5
            Invoke-RestMethod -Method Post -Uri "http://localhost:$Port/v1/data/httpapi/rbac/allow" `
                -ContentType 'application/json' -Body $body | ConvertTo-Json -Compress
        }
        'bench' {
            Invoke-Opa bench -d modules/03-data-rbac --ignore '*_test.rego' `
                -i modules/01-fundamentals/inputs/input.json 'data.httpapi.rbac.allow'
        }
        'capstone' { Invoke-Opa test -v capstone/starter }
        'capstone-coverage' {
            & $Opa test --coverage --threshold 100 capstone/starter | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'capstone coverage below 100%' }
            Write-Host 'capstone coverage 100%'
        }
        'clean' { Remove-Item -Force -ErrorAction SilentlyContinue bundle.tar.gz, coverage.json }
    }
}

Invoke-Target $Target
