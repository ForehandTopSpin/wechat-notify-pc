param(
    [Parameter(Mandatory = $true)]
    [string]$ExePath
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
    throw "Artifact not found: $ExePath"
}

$bytes = [System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $ExePath).Path)
if ($bytes.Length -lt 0x100) {
    throw 'Artifact is too small to be a PE file'
}

$peOffset = [System.BitConverter]::ToInt32($bytes, 0x3C)
if ($peOffset -lt 0 -or $peOffset + 6 -gt $bytes.Length) {
    throw 'Invalid PE offset'
}
if ([System.BitConverter]::ToUInt32($bytes, $peOffset) -ne 0x00004550) {
    throw 'Artifact is not a PE file'
}
$machine = [System.BitConverter]::ToUInt16($bytes, $peOffset + 4)
if ($machine -ne 0x8664) {
    throw ('Artifact is not x64 (machine=0x{0:X4})' -f $machine)
}

# String literals in this MSVC build are UTF-16LE. Decode from both possible
# alignments, plus UTF-8/ASCII, so markers cannot hide behind a one-byte shift.
$ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
$utf8 = [System.Text.Encoding]::UTF8.GetString($bytes)
$unicode0 = [System.Text.Encoding]::Unicode.GetString($bytes)
$unicode1 = if ($bytes.Length -gt 1) {
    [System.Text.Encoding]::Unicode.GetString($bytes, 1, $bytes.Length - 1)
} else {
    ''
}

$banned = @(
    'WeChatA11yPatch',
    'Weixin.dll',
    '--a11y-elevated',
    '修复读不到会话',
    '打补丁',
    '打赏',
    'cdn.jsdelivr.net',
    'raw.githubusercontent.com',
    '/repos/Amo-1212/',
    'WeChatNotify-Donors'
)
foreach ($term in $banned) {
    if ($ascii.Contains($term) -or $utf8.Contains($term) -or $unicode0.Contains($term) -or $unicode1.Contains($term)) {
        throw "Forbidden marker found in artifact: $term"
    }
}

$required = @(
    '/repos/ForehandTopSpin/wechat-notify-pc/releases/latest',
    'WeChatNotify.exe'
)
foreach ($term in $required) {
    if (-not ($ascii.Contains($term) -or $utf8.Contains($term) -or $unicode0.Contains($term) -or $unicode1.Contains($term))) {
        throw "Required marker not found in artifact: $term"
    }
}

Write-Host 'Artifact verification passed: x64 PE, no patch/donation markers, fork update endpoint present.'
