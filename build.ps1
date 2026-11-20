param([string]$OutputDirectory = (Join-Path $PSScriptRoot 'build'))

$ErrorActionPreference = 'Stop'
$compiler = Get-Command cl.exe -CommandType Application -ErrorAction SilentlyContinue
if (-not $compiler) {
    throw 'Open an x64 Native Tools command prompt for Visual Studio before building Mrad Core.'
}

$expectedJsonHash = 'AAF127C04CB31C406E5B04A63F1AE89369FCCDE6D8FA7CDDA1ED4F32DFC5DE63'
$jsonHeader = Join-Path $PSScriptRoot 'vendor/json.hpp'
if ((Get-FileHash -LiteralPath $jsonHeader -Algorithm SHA256).Hash -ne $expectedJsonHash) {
    throw 'Vendored JSON header fingerprint mismatch.'
}

$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$sources = 'core_565.cpp', 'core.cpp', 'authorization_ipc.cpp' |
    ForEach-Object { Join-Path $PSScriptRoot $_ }
$flags = '/nologo', '/MP', '/std:c++20', '/utf-8', '/EHsc', '/O2', '/MT', '/GS', '/guard:cf', '/W4', '/WX'
$linkFlags = 'bcrypt.lib', 'winhttp.lib', 'advapi32.lib', 'psapi.lib', '/MACHINE:X64', '/DYNAMICBASE', '/NXCOMPAT', '/Brepro'

New-Item -ItemType Directory -Path $output -Force | Out-Null
Push-Location -LiteralPath $output
try {
    & $compiler.Source @flags @sources '/Fe:Mrad Core.exe' /link @linkFlags
    if ($LASTEXITCODE -ne 0) { throw 'Mrad Core build failed.' }
} finally {
    Pop-Location
}
