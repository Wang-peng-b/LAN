param(
    [string]$RuntimeZip,
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$compiler = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$runtimeName = 'python-3.13.17-embed-amd64.zip'
$runtimeHash = '9E35319BFFEDAB8B36AD44D8F377CB4F1733BCEC257A0B6D04D94F01486DDB38'
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $root 'dist' }
$output = New-Item -ItemType Directory -Force -Path $OutputDirectory
$stage = Join-Path $output.FullName ('.build-' + [Guid]::NewGuid().ToString('N'))
$package = Join-Path $stage 'LAN-Transfer'
New-Item -ItemType Directory -Path $package | Out-Null
try {
    if (-not $RuntimeZip) {
        $RuntimeZip = Join-Path $stage $runtimeName
        Invoke-WebRequest -UseBasicParsing -TimeoutSec 120 -Uri "https://www.python.org/ftp/python/3.13.17/$runtimeName" -OutFile $RuntimeZip
    }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $RuntimeZip).Hash -ne $runtimeHash) {
        throw 'The embedded Python ZIP does not match the expected SHA-256.'
    }
    Expand-Archive -LiteralPath $RuntimeZip -DestinationPath (Join-Path $package 'python')
    foreach ($name in @('server.py', 'index.html', 'launcher.py', 'run.bat', 'stop.bat', 'README.md')) {
        Copy-Item -LiteralPath (Join-Path $root $name) -Destination $package
    }

    $exe = Join-Path $package 'LAN Transfer.exe'
    & $compiler /nologo /target:winexe /platform:x64 /optimize+ /debug- "/out:$exe" (Join-Path $PSScriptRoot 'Launcher.cs')
    if ($LASTEXITCODE -ne 0) { throw 'Windows launcher compilation failed.' }

    $zip = Join-Path $output.FullName 'LAN-Transfer-portable-win64.zip'
    Compress-Archive -LiteralPath $package -DestinationPath $zip -Force
    Get-Item -LiteralPath $zip
}
finally {
    $resolvedStage = (Resolve-Path -LiteralPath $stage).ProviderPath
    $resolvedOutput = (Resolve-Path -LiteralPath $output.FullName).ProviderPath
    if ((Split-Path -Parent $resolvedStage) -eq $resolvedOutput -and
        (Split-Path -Leaf $resolvedStage) -match '^\.build-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $resolvedStage -Recurse -Force
    }
}
