#requires -Version 7.4
# Run only from a reviewed local checkout on the signing workstation.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Initialize','Check','Sign','SignSource')][string]$Mode,
    [string]$Directory
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Для этого ключа требуется Windows DPAPI.' }
$store = Join-Path ([Environment]::GetFolderPath('UserProfile')) 'AppData\Local\AZ-Hub\ReleaseSigning'
$secret = Join-Path $store 'release-1.dpapi'
$public = Join-Path $store 'release-1.pem'
$scope = [Security.Cryptography.DataProtectionScope]::CurrentUser
$padding = [Security.Cryptography.RSASignaturePadding]::Pss
$hash = [Security.Cryptography.HashAlgorithmName]::SHA256
$context = [Text.Encoding]::ASCII.GetBytes('AZ Hub release signing v1')

function Write-NewReleaseFile([string]$Path, [byte[]]$Data) {
    $stream = [IO.File]::Open($Path, 'CreateNew', 'Write', 'None')
    try {
        $stream.Write($Data, 0, $Data.Length)
        $stream.Flush($true)
    } finally { $stream.Dispose() }
}

function Read-ReleaseChecksums([string]$Folder, [string]$Manifest) {
    $file = Get-Item -LiteralPath (Join-Path $Folder $Manifest)
    if ($file.Length -gt 65536 -or $file.LinkType) { throw 'Проверьте SHA256SUMS.' }
    $bytes = [IO.File]::ReadAllBytes($file.FullName)
    $text = [Text.Encoding]::ASCII.GetString($bytes)
    $pattern = '\A[a-f0-9]{64}  (az-hub-(?:\d+\.\d+\.\d+\.tar\.gz|calls-\d+-linux-amd64\.tar\.xz))\n[a-f0-9]{64}  \1\.cdx\.json\n\z'
    if ($Manifest -eq 'SOURCE-SHA256SUMS') {
        $pattern = '\A[a-f0-9]{64}  az-hub-calls-4-source\.tar\.xz\n\z'
    }
    if ($text -cnotmatch $pattern) { throw "Неожиданный состав $Manifest." }
    foreach ($line in $text.TrimEnd().Split([char]10)) {
        $item = Get-Item -LiteralPath (Join-Path $Folder $line.Substring(66))
        if ($item.LinkType -or (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash -ne $line.Substring(0,64)) {
            throw 'Вложение изменилось после сборки.'
        }
    }
    return ,$bytes
}

$rsa = [Security.Cryptography.RSA]::Create(3072)
try {
    if ($Mode -eq 'Initialize') {
        if ((Test-Path -LiteralPath $secret) -or (Test-Path -LiteralPath $public)) {
            throw 'Ключ уже существует. Перезапись запрещена.'
        }
        if ((Test-Path -LiteralPath $store) -and (Get-ChildItem -LiteralPath $store -Force)) {
            throw 'Для создания ключа нужен новый или пустой каталог.'
        }
        [void][IO.Directory]::CreateDirectory($store)
        if ((Get-Item -LiteralPath $store).LinkType) { throw 'Проверьте путь к ключу.' }
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        Set-Acl -LiteralPath $store -AclObject $acl
        $raw = $rsa.ExportPkcs8PrivateKey()
        try {
            $locked = [Security.Cryptography.ProtectedData]::Protect($raw, $context, $scope)
        } finally { [Array]::Clear($raw) }
        Write-NewReleaseFile $secret $locked
        Write-NewReleaseFile $public ([Text.Encoding]::ASCII.GetBytes($rsa.ExportSubjectPublicKeyInfoPem() + [char]10))
    }
    $locked = [IO.File]::ReadAllBytes($secret)
    $raw = [Security.Cryptography.ProtectedData]::Unprotect($locked, $context, $scope)
    try {
        $consumed = 0
        $rsa.ImportPkcs8PrivateKey($raw, [ref]$consumed)
        if ($consumed -ne $raw.Length -or $rsa.KeySize -ne 3072) { throw 'Проверьте ключ выпуска.' }
    } finally { [Array]::Clear($raw) }
    if ($rsa.ExportSubjectPublicKeyInfoPem() -cne [IO.File]::ReadAllText($public).Trim()) {
        throw 'Открытый ключ не соответствует закрытому.'
    }
    $fingerprint = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($rsa.ExportSubjectPublicKeyInfo()))
    Write-Output "SHA256 (SPKI) $fingerprint"
    if ($Mode -in 'Sign','SignSource') {
        $folder = (Resolve-Path -LiteralPath $Directory).ProviderPath
        $manifest = if ($Mode -eq 'SignSource') { 'SOURCE-SHA256SUMS' } else { 'SHA256SUMS' }
        $data = Read-ReleaseChecksums $folder $manifest
        $pin = Join-Path $PSScriptRoot '../overlay/bin/az_release.py'
        if (-not [IO.File]::ReadAllText($pin).Contains($rsa.ExportSubjectPublicKeyInfoPem())) {
            throw 'В этой версии закреплён другой ключ.'
        }
    } else {
        $data = [Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
    }
    $signature = $rsa.SignData($data, $hash, $padding)
    if (-not $rsa.VerifyData($data, $signature, $hash, $padding)) { throw 'Подпись не прошла проверку.' }
    if ($Mode -in 'Sign','SignSource') {
        Write-NewReleaseFile (Join-Path $folder "$manifest.sig") $signature
    }
} finally { $rsa.Dispose() }
