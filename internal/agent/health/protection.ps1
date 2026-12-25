# MiniRMM: what protects this machine (read-only). Run by the agent as
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File protection.ps1 -Out result.json
# It asks Windows about Microsoft Defender, other antivirus programs and
# BitLocker, and writes one JSON object to -Out. It changes nothing, and it
# never reads a recovery key.
param([Parameter(Mandatory = $true)][string]$Out)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$result = @{
    defender = $null; defenderError = ''; defenderService = ''
    center = $false; others = @()
    bitlocker = $false; bitlockerError = ''; drives = @(); systemDrive = [string]$env:SystemDrive
}

function ConvertTo-Stamp($time) {
    if ($null -eq $time) { return '' }
    return $time.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}

$defender = 'root/Microsoft/Windows/Defender'
try {
    $s = Get-CimInstance -Namespace $defender -ClassName 'MSFT_MpComputerStatus' -OperationTimeoutSec 30
    if ($null -ne $s) {
        $result.defender = @{
            mode          = [string]$s.AMRunningMode
            service       = [bool]$s.AMServiceEnabled
            antivirus     = [bool]$s.AntivirusEnabled
            realtime      = [bool]$s.RealTimeProtectionEnabled
            tamper        = [bool]$s.IsTamperProtected
            definitions   = [string]$s.AntivirusSignatureVersion
            definitionsAt = ConvertTo-Stamp $s.AntivirusSignatureLastUpdated
            quickScan     = ConvertTo-Stamp $s.QuickScanEndTime
            fullScan      = ConvertTo-Stamp $s.FullScanEndTime
            threats       = @()
            threatsError  = ''
        }
    }
} catch {
    $result.defenderError = [string]$_.Exception.Message
}
if ($null -eq $result.defender) {
    # Not installed, stopped, or just not answering?
    $service = Get-Service -Name 'WinDefend' -ErrorAction SilentlyContinue
    if ($null -ne $service) { $result.defenderService = [string]$service.Status }
} elseif ($result.defender.service) {
    try {
        $active = @(Get-CimInstance -Namespace $defender -ClassName 'MSFT_MpThreat' -OperationTimeoutSec 30 | Where-Object { $_.IsActive } | Select-Object -First 20)
        $result.defender.threats = @($active | ForEach-Object { [string]$_.ThreatName })
    } catch {
        $result.defender.threatsError = [string]$_.Exception.Message
    }
}

# Windows Security Center knows the others. On Windows Server it is missing,
# or (2025) it is there and the others can't register with it: nothing listed
# doesn't mean that there is none.
try {
    foreach ($p in @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'AntiVirusProduct' -OperationTimeoutSec 30)) {
        if ($null -eq $p -or $p.instanceGuid -eq '{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}') { continue } # Defender itself
        $result.others += @{ name = [string]$p.displayName; state = [int64]$p.productState }
    }
    $os = Get-CimInstance -ClassName 'Win32_OperatingSystem' -OperationTimeoutSec 30
    $result.center = 1 -eq $os.ProductType # 2 and 3 are servers
} catch { }

# Without the BitLocker feature (Windows Server) there is nothing to ask.
try {
    foreach ($v in @(Get-CimInstance -Namespace 'root/cimv2/Security/MicrosoftVolumeEncryption' -ClassName 'Win32_EncryptableVolume' -OperationTimeoutSec 30)) {
        if ($null -eq $v -or -not $v.DriveLetter -or 2 -eq $v.VolumeType) { continue } # hidden or removable
        $d = @{ drive = [string]$v.DriveLetter; protection = [int]$v.ProtectionStatus; conversion = -1; percent = 0; method = 0; protectors = -1 }
        try {
            $c = Invoke-CimMethod -InputObject $v -MethodName 'GetConversionStatus' -OperationTimeoutSec 30
            if ($c.ReturnValue -eq 0) { $d.conversion = [int]$c.ConversionStatus; $d.percent = [int]$c.EncryptionPercentage }
            $m = Invoke-CimMethod -InputObject $v -MethodName 'GetEncryptionMethod' -OperationTimeoutSec 30
            if ($m.ReturnValue -eq 0) { $d.method = [int]$m.EncryptionMethod }
            # The IDs of what opens the drive (TPM, password), not the keys.
            $k = Invoke-CimMethod -InputObject $v -MethodName 'GetKeyProtectors' -Arguments @{ KeyProtectorType = [uint32]0 } -OperationTimeoutSec 30
            if ($k.ReturnValue -eq 0) { $d.protectors = @($k.VolumeKeyProtectorID | Where-Object { $_ }).Count }
        } catch { }
        $result.drives += $d
    }
    $result.bitlocker = $true
} catch {
    if (@('InvalidNamespace', 'InvalidClass') -notcontains [string]$_.Exception.NativeErrorCode) {
        $result.bitlockerError = [string]$_.Exception.Message
    }
}

ConvertTo-Json -InputObject $result -Depth 5 -Compress | Set-Content -LiteralPath $Out -Encoding UTF8
