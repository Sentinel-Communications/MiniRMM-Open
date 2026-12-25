# MiniRMM agent installer for Windows.
#
# From the MiniRMM server (the Enroll page gives the full command), in an
# elevated PowerShell:
#   curl.exe -fsSk --pinnedpubkey "sha256//PIN" -o "$env:ProgramFiles\minirmm-install.ps1" https://SERVER:8443/dl/install.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File "$env:ProgramFiles\minirmm-install.ps1" `
#     -BaseUrl https://SERVER:8443/dl -Pin "sha256//PIN" -Server SERVER:8444 -CaFp SHA256 -Token mre_...
#
# Every download goes through curl.exe (Windows' own TLS, TLS 1.3 included;
# PowerShell 5.1's Invoke-WebRequest can't reach the server) with the
# server's key pinned. The agent is checked against SHA256SUMS and, when this
# script carries a release key (`make dist` writes it below), against its
# signed manifest, with an Ed25519 check written here in PowerShell: .NET
# Framework has none, and letting the downloaded agent check itself would
# prove nothing. The checker first tests itself on RFC 8032 test vectors.
#
# Script and downloads lie under Program Files, not in %TEMP%: there, a
# program running without administrator rights could swap a file between its
# check and its start.
param(
    [Parameter(Mandatory = $true)][string]$BaseUrl,
    [string]$Pin = '',
    [Parameter(Mandatory = $true)][string]$Server,
    [Parameter(Mandatory = $true)][string]$CaFp,
    [string]$Token = $env:MINIRMM_ENROLL_TOKEN,
    [switch]$SkipSignature
)
$ErrorActionPreference = 'Stop'
# Filled in by `make dist`: the trusted base64 Ed25519 public keys, separated
# by commas (a release signed by any of them passes); empty in a dev build.
$ReleasePub = ''

$Programs = [Environment]::GetFolderPath('ProgramFiles')
$Tmp = ''

# Tidy removes the downloads, and this script if it was saved as above.
function Tidy {
    if ($Tmp -ne '') { Remove-Item -Recurse -Force $Tmp -ErrorAction SilentlyContinue }
    $own = Join-Path $Programs 'minirmm-install.ps1'
    if ($PSCommandPath -eq $own) { Remove-Item -Force $own -ErrorAction SilentlyContinue }
}

function Die($msg) {
    Tidy
    Write-Host "minirmm install: $msg" -ForegroundColor Red
    exit 1
}

# --- checks ---
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Die 'run this in an elevated PowerShell (Run as administrator)'
}
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    Die "PowerShell is restricted on this host ($($ExecutionContext.SessionState.LanguageMode)); the agent needs full PowerShell for Windows Update"
}
if ($Token -eq '') { Die '-Token is required (or set MINIRMM_ENROLL_TOKEN)' }
if (-not $BaseUrl.StartsWith('https://')) { Die '-BaseUrl must be https' }
# A 32-bit PowerShell on 64-bit Windows says x86 in PROCESSOR_ARCHITECTURE,
# and what the machine really is in PROCESSOR_ARCHITEW6432.
$arch = $env:PROCESSOR_ARCHITEW6432
if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
$Platform = 'windows/amd64'
switch ($arch) {
    'AMD64' { }
    'ARM64' { Write-Host 'ARM64 Windows: installing the x64 agent, which Windows runs under emulation' }
    'x86' { $Platform = 'windows/386' }
    default { Die "unsupported architecture $arch" }
}
$curl = Join-Path ([Environment]::SystemDirectory) 'curl.exe'
if (-not (Test-Path $curl)) { Die "curl.exe not found ($curl); it ships with Windows 10 1803 and later" }
$Name = "minirmm-agent-$($Platform.Replace('/', '-')).exe"

$Tmp = Join-Path $Programs ('minirmm-install-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $Tmp | Out-Null

function Fetch($file) {
    $dest = Join-Path $Tmp $file
    $url = "$BaseUrl/$file"
    if ($Pin -ne '') {
        # -k turns off CA checks only because the pin replaces them: curl
        # still refuses any server whose key does not match.
        & $curl -fsSk --proto '=https' --pinnedpubkey $Pin -o $dest $url
    } else {
        & $curl -fsS --proto '=https' -o $dest $url
    }
    if ($LASTEXITCODE -eq 22 -and $file -eq 'minirmm-agent-windows-386.exe') {
        Die "the server doesn't offer the agent for 32-bit Windows. If it was upgraded from the dashboard, run its release's install-server.sh once more on the server, with --force"
    }
    if ($LASTEXITCODE -ne 0) { Die "could not download $file (curl exit $LASTEXITCODE)" }
    return $dest
}

# --- Ed25519 (RFC 8032), verify only ---
Add-Type -AssemblyName System.Numerics
$BI = [System.Numerics.BigInteger]
$P = $BI::Pow(2, 255) - 19
$L = $BI::Pow(2, 252) + $BI::Parse('27742317777372353535851937790883648493')

# Md is a mod p in 0..p-1. The cast makes the arithmetic BigInteger's even
# when a is a plain number (an int on the left would not be).
function Md($a) {
    $r = ([System.Numerics.BigInteger]$a) % $P
    if ($r.Sign -lt 0) { $r = $r + $P }
    return $r
}
function Inv($a) { return $BI::ModPow((Md $a), $P - 2, $P) }
$D = Md ((Md (-121665)) * (Inv 121666))
$SqrtM1 = $BI::ModPow(2, $BI::Divide($P - 1, 4), $P)

# Le reads little-endian bytes as a non-negative integer.
function Le([byte[]]$b) { return New-Object System.Numerics.BigInteger (, [byte[]]($b + [byte]0)) }

function Decode([byte[]]$b) {
    if ($b.Length -ne 32) { return $null }
    $c = [byte[]]$b.Clone()
    $sign = ($c[31] -shr 7) -band 1
    $c[31] = $c[31] -band 0x7f
    $y = Le $c
    if ($y -ge $P) { return $null }
    $x2 = Md ((Md ($y * $y - 1)) * (Inv (Md ($D * $y * $y + 1))))
    $x = $BI::ModPow($x2, $BI::Divide($P + 3, 8), $P)
    if (-not (Md ($x * $x - $x2)).IsZero) { $x = Md ($x * $SqrtM1) }
    if (-not (Md ($x * $x - $x2)).IsZero) { return $null }
    if ($x.IsZero -and $sign -eq 1) { return $null }
    $xodd = 0
    if (-not $x.IsEven) { $xodd = 1 }
    if ($xodd -ne $sign) { $x = $P - $x }
    return , @($x, $y, $BI::One, (Md ($x * $y)))
}

function Add($p, $q) {
    $a = Md (($p[1] - $p[0]) * ($q[1] - $q[0]))
    $b = Md (($p[1] + $p[0]) * ($q[1] + $q[0]))
    $c = Md ($p[3] * 2 * $D * $q[3])
    $d = Md ($p[2] * 2 * $q[2])
    $e = Md ($b - $a); $f = Md ($d - $c); $g = Md ($d + $c); $h = Md ($b + $a)
    return , @((Md ($e * $f)), (Md ($g * $h)), (Md ($f * $g)), (Md ($e * $h)))
}

# Mul is [s]pt for s given as little-endian bytes.
function Mul([byte[]]$s, $pt) {
    $q = @($BI::Zero, $BI::One, $BI::One, $BI::Zero)
    for ($i = 255; $i -ge 0; $i--) {
        $q = Add $q $q
        $byte = $i -shr 3
        if ($byte -lt $s.Length -and ((($s[$byte] -shr ($i -band 7)) -band 1) -eq 1)) { $q = Add $q $pt }
    }
    return , $q
}

function SameP($p, $q) {
    return (Md ($p[0] * $q[2] - $q[0] * $p[2])).IsZero -and (Md ($p[1] * $q[2] - $q[1] * $p[2])).IsZero
}

$Base = Decode ([byte[]](@(0x58) + @(0x66) * 31))

function Ed25519Verify([byte[]]$pub, [byte[]]$msg, [byte[]]$sig) {
    if ($pub.Length -ne 32 -or $sig.Length -ne 64) { return $false }
    $A = Decode $pub
    $R = Decode ([byte[]]$sig[0..31])
    if ($null -eq $A -or $null -eq $R) { return $false }
    $sBytes = [byte[]]$sig[32..63]
    if ((Le $sBytes) -ge $L) { return $false }
    $sha = [Security.Cryptography.SHA512]::Create()
    $hb = $sha.ComputeHash([byte[]]([byte[]]$sig[0..31] + $pub + $msg))
    $h = (Le $hb) % $L
    $hBytes = $h.ToByteArray()
    return SameP (Mul $sBytes $Base) (Add $R (Mul $hBytes $A))
}

# --- download and check ---
Write-Host "Downloading $Name"
$sums = Fetch 'SHA256SUMS'
$exe = Fetch $Name
$want = ''
foreach ($line in [IO.File]::ReadAllLines($sums)) {
    $f = $line.Trim() -split '\s+'
    if ($f.Count -eq 2 -and ($f[1] -eq $Name -or $f[1] -eq "*$Name")) { $want = $f[0].ToLowerInvariant() }
}
if ($want -eq '') { Die "$Name is not listed in SHA256SUMS" }
$got = (Get-FileHash -Algorithm SHA256 -Path $exe).Hash.ToLowerInvariant()
if ($got -ne $want) { Die "checksum mismatch for $Name" }

if ($ReleasePub -eq '') {
    Write-Host 'Development build without a release key: checked against SHA256SUMS only'
} elseif ($SkipSignature) {
    Write-Host 'WARNING: -SkipSignature given: checked against SHA256SUMS only' -ForegroundColor Yellow
} else {
    Write-Host 'Checking the signature checker (RFC 8032 test vectors)...'
    $vpub = [Convert]::FromBase64String('PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=')
    $vsig = [Convert]::FromBase64String('kqAJqfDUyrhyDoILX2QlQKKye1QWUD+Ps3YiI+vbadoIWsHkPhWZbkWPNhPQ8R2MOHsurrQwKu6wDSkWErsMAA==')
    if (-not (Ed25519Verify $vpub ([byte[]]@(0x72)) $vsig) -or (Ed25519Verify $vpub ([byte[]]@(0x73)) $vsig)) {
        Die 'the signature checker failed its self-test on this machine; nothing was installed (report this; -SkipSignature installs on the SHA256SUMS check alone)'
    }
    $man = Fetch "$Name.manifest.json"
    $sigFile = Fetch "$Name.sig"
    $manBytes = [IO.File]::ReadAllBytes($man)
    try {
        $sigBytes = [Convert]::FromBase64String(([IO.File]::ReadAllText($sigFile)).Trim())
    } catch { Die "malformed signature for $Name" }
    $keys = @($ReleasePub.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
    $signed = $false
    foreach ($k in $keys) {
        try { $kb = [Convert]::FromBase64String($k) } catch { Die 'bad release key in install.ps1' }
        if ($kb.Length -ne 32) { Die 'bad release key in install.ps1' }
        if (Ed25519Verify $kb $manBytes $sigBytes) { $signed = $true; break }
    }
    if (-not $signed) {
        Die "release signature check FAILED for ${Name}: its manifest is not signed by this installation's release key (tried $($keys.Count))"
    }
    $m = [Text.Encoding]::UTF8.GetString($manBytes) | ConvertFrom-Json
    if ($m.sha256 -ne $got) { Die "$Name does not match its signed manifest" }
    if ([int64]$m.size -ne (Get-Item $exe).Length) { Die "$Name size does not match its signed manifest" }
    if ($m.platform -ne $Platform) { Die "the signed manifest is for $($m.platform), not $Platform" }
    Write-Host "Release signature OK ($($m.version))"
}
Write-Host "Agent: $(& $exe version)"

# --- install ---
if (Get-Service -Name 'minirmm-agent' -ErrorAction SilentlyContinue) {
    Write-Host 'Replacing the installed MiniRMM Agent service'
    & $exe service uninstall
    for ($i = 0; $i -lt 30 -and (Get-Service -Name 'minirmm-agent' -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Seconds 1 }
}
Write-Host "Enrolling with $Server"
$enroll = @('enroll', '--server', $Server, '--ca-fp', $CaFp)
if (Test-Path (Join-Path $env:ProgramData 'MiniRMM\state\identity.json')) { $enroll += '--force' }
$env:MINIRMM_ENROLL_TOKEN = $Token
& $exe @enroll
$code = $LASTEXITCODE
Remove-Item Env:\MINIRMM_ENROLL_TOKEN
if ($code -ne 0) { Die "enrollment failed (exit $code)" }
& $exe service install
if ($LASTEXITCODE -ne 0) { Die "installing the service failed (exit $LASTEXITCODE)" }
Tidy
Write-Host 'Done. Log: C:\ProgramData\MiniRMM\agent.log'
