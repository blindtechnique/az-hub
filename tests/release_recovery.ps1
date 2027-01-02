#requires -Version 7.4
# Offline. The signing tool runs only after its store has been redirected to a fresh lab.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Windows DPAPI required' }
$code = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '../tools/release-key.ps1'))
$line = '$store = Join-Path ([Environment]::GetFolderPath(''UserProfile'')) ''AppData\Local\AZ-Hub\ReleaseSigning'''
if (-not $code.Contains($line)) { throw 'Unknown signing tool, refusing to run.' }
$code = $code.Replace($line, '$store = Join-Path $PSScriptRoot ''training''')
if ($code -match 'UserProfile|ReleaseSigning|GetFolderPath') { throw 'Unexpected store access.' }
$lab = [IO.Directory]::CreateTempSubdirectory("az-release-drill-")
try {
    $prints = @()
    foreach ($part in 'A','B') {
        $base = Join-Path $lab.FullName $part
        [void][IO.Directory]::CreateDirectory($base)
        $tool = Join-Path $base 'training.ps1'
        [IO.File]::WriteAllText($tool, $code)
        $initial = & $tool -Mode Initialize
        if ($initial -notmatch '^SHA256 \(SPKI\) [A-F0-9]{64}$' -or ($initial -ne (& $tool -Mode Check))) {
            throw 'Signing self-test failed'
        }
        $prints += $initial
        if ($part -eq 'A') {
            # Simulate loss of the protected blob, never remove a real Windows profile.
            Remove-Item -LiteralPath (Join-Path $base 'training/release-1.dpapi')
            foreach ($mode in 'Check','Initialize') {
                $failed = $false
                try { $null = & $tool -Mode $mode } catch { $failed = $true }
                if (-not $failed) { throw 'The old identity must not be silently replaced.' }
            }
        }
    }
    if ($prints[0] -eq $prints[1]) { throw 'Expected independent public keys' }
    'PASS DPAPI CurrentUser / missing signing key / no overwrite / replacement'
} finally {
    $dir = Get-Item -LiteralPath $lab.FullName
    if (-not $dir.LinkType -and $dir.Name.StartsWith('az-release-drill-') -and
        $dir.Parent.FullName -eq [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetTempPath())) {
        Remove-Item -LiteralPath $dir.FullName -Recurse -Force
    }
}
