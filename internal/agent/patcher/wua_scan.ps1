# MiniRMM: Windows Update scan (read-only). Run by the agent as
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File scan.ps1 -Out result.json
# It searches for updates that are not installed, reads the reboot flags
# and the Windows Update policy keys, and writes one JSON object to -Out
# (UTF-8, no BOM). It never downloads or installs anything.
param([Parameter(Mandatory = $true)][string]$Out)
$ErrorActionPreference = 'Stop'
$result = [ordered]@{
    language = $ExecutionContext.SessionState.LanguageMode.ToString()
    error    = ''
    hresult  = ''
}

function Write-Result {
    $json = ConvertTo-Json -InputObject $result -Depth 6 -Compress
    [IO.File]::WriteAllText($Out, $json, (New-Object Text.UTF8Encoding $false))
}

function Get-Value($path, $name) {
    $p = Get-ItemProperty -Path $path -Name $name -ErrorAction SilentlyContinue
    if ($null -eq $p) { return $null }
    return $p.$name
}

if ($result.language -ne 'FullLanguage') {
    Write-Result
    exit 0
}

# Reboot flags: the Windows Update agent's own, and the two registry keys
# Component Based Servicing and Windows Update set.
$reboot = [ordered]@{ wua = $false; cbs = $false; wu = $false }
try { $reboot.wua = [bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired } catch { }
$reboot.cbs = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
$reboot.wu = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
$result.reboot = $reboot

$nt = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$result.build = '{0}.{1}' -f (Get-Value $nt 'CurrentBuildNumber'), (Get-Value $nt 'UBR')

# Policy: WSUS, Windows Update for Business deferrals and pauses, automatic
# update settings, MDM (Intune).
$wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$au = "$wu\AU"
$mdm = 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Update'
$mdmValues = @()
if (Test-Path $mdm) {
    $mdmValues = @((Get-Item $mdm).Property | Where-Object { $_ -notlike '*_ProviderSet' -and $_ -notlike '*_WinningProvider' })
}
$result.policy = [ordered]@{
    wuServer         = [string](Get-Value $wu 'WUServer')
    useWUServer      = Get-Value $au 'UseWUServer'
    noAutoUpdate     = Get-Value $au 'NoAutoUpdate'
    auOptions        = Get-Value $au 'AUOptions'
    deferQualityDays = Get-Value $wu 'DeferQualityUpdatesPeriodInDays'
    deferFeatureDays = Get-Value $wu 'DeferFeatureUpdatesPeriodInDays'
    pauseQuality     = [string](Get-Value $wu 'PauseQualityUpdatesStartTime')
    mdm              = $mdmValues
}

try {
    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'MiniRMM'
    $searcher = $session.CreateUpdateSearcher()
    $found = $searcher.Search("IsInstalled=0 and Type='Software' or IsInstalled=0 and Type='Driver'")

    # Past attempts, newest first, by update ID and revision. Only extra
    # information: a scan works without it.
    $past = @{}
    try {
        $total = $searcher.GetTotalHistoryCount()
        if ($total -gt 0) {
            foreach ($h in $searcher.QueryHistory(0, [Math]::Min($total, 300))) {
                $key = '{0}.{1}' -f $h.UpdateIdentity.UpdateID, $h.UpdateIdentity.RevisionNumber
                if (-not $past.ContainsKey($key)) { $past[$key] = New-Object System.Collections.ArrayList }
                if ($past[$key].Count -ge 10) { continue }
                $hr = ''
                if ($h.HResult -ne 0) { $hr = '0x{0:X8}' -f [int]$h.HResult }
                [void]$past[$key].Add([ordered]@{
                    date    = ([DateTime]$h.Date).ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
                    op      = [int]$h.Operation
                    result  = [int]$h.ResultCode
                    hresult = $hr
                })
            }
        }
    } catch { }

    $updates = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt $found.Updates.Count; $i++) {
        $u = $found.Updates.Item($i)
        $cats = New-Object System.Collections.ArrayList
        for ($j = 0; $j -lt $u.Categories.Count; $j++) {
            $c = $u.Categories.Item($j)
            [void]$cats.Add([ordered]@{ id = [string]$c.CategoryID; name = [string]$c.Name; type = [string]$c.Type })
        }
        $kbs = @()
        for ($j = 0; $j -lt $u.KBArticleIDs.Count; $j++) { $kbs += [string]$u.KBArticleIDs.Item($j) }
        $key = '{0}.{1}' -f $u.Identity.UpdateID, $u.Identity.RevisionNumber
        $history = @()
        if ($past.ContainsKey($key)) { $history = @($past[$key]) }
        [void]$updates.Add([ordered]@{
            id         = [string]$u.Identity.UpdateID
            rev        = [int]$u.Identity.RevisionNumber
            title      = [string]$u.Title
            kbs        = $kbs
            severity   = [string]$u.MsrcSeverity
            categories = @($cats)
            type       = [int]$u.Type
            hidden     = [bool]$u.IsHidden
            browseOnly = [bool]$u.BrowseOnly
            downloaded = [bool]$u.IsDownloaded
            size       = [int64]$u.MaxDownloadSize
            reboot     = [int]$u.InstallationBehavior.RebootBehavior
            # Installed, but finished only by a restart: the search still
            # lists it as not installed.
            installedPendingReboot = [bool]$u.RebootRequired
            history = $history
        })
    }
    $result.updates = @($updates)
} catch {
    $result.error = $_.Exception.Message
    $hr = $_.Exception.HResult
    if ($_.Exception.InnerException) { $hr = $_.Exception.InnerException.HResult }
    $result.hresult = '0x{0:X8}' -f $hr
}
Write-Result
