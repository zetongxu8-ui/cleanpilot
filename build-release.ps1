param(
    [string]$Dotnet = "dotnet",
    [string]$Output = (Join-Path $PSScriptRoot "publish")
)

$ErrorActionPreference = "Stop"

& $Dotnet restore $PSScriptRoot
if ($LASTEXITCODE -ne 0) { throw "restore failed" }

& $Dotnet publish $PSScriptRoot -c Release -r win-x64 --self-contained true -o $Output
if ($LASTEXITCODE -ne 0) { throw "publish failed" }

$exe = Join-Path $Output "CleanPilot.exe"
if (-not (Test-Path -LiteralPath $exe)) { throw "published executable not found" }

Get-FileHash -Algorithm SHA256 -LiteralPath $exe | Format-List
