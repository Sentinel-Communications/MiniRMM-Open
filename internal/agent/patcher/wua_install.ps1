# MiniRMM: install Windows updates. Run by the agent as
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File install.ps1 -Ids ids.txt -Out result.json
# -Ids is a file with one update ID per line: exactly the updates the agent
# checked against its patch limits. Only those are downloaded and installed;
# nothing else. Progress lines go to standard output, the result is one JSON
# object in -Out (UTF-8, no BOM). It never restarts the machine.
param(
    [Parameter(Mandatory = $true)][string]$Ids,
    [Parameter(Mandatory = $true)][string]$Out
)
$ErrorActionPreference = 'Stop'
$result = [ordered]@{
    language = $ExecutionContext.SessionState.LanguageMode.ToString()
    error    = ''
    hresult  = ''
    missing  = @()
    download = 0
    install  = 0
    reboot   = $false
    items    = @()
}

function Write-Result {
    $json = ConvertTo-Json -InputObject $result -Depth 6 -Compress
    [IO.File]::WriteAllText($Out, $json, (New-Object Text.UTF8Encoding $false))
}

function Say($text) {
    [Console]::Out.WriteLine($text)
    [Console]::Out.Flush()
}


if ($result.language -ne 'FullLanguage') {
    Write-Result
    exit 0
}

# Windows Update's Download() and Install() block and report nothing until
# they finish, which can take an hour. A second runspace prints a line every
# 30 seconds meanwhile: the phase, the minutes, and while downloading the
# bytes Delivery Optimization (which does the downloading) has so far. It
# only reads; it never touches the Windows Update objects.
$tick = [hashtable]::Synchronized(@{ phase = ''; since = [DateTime]::UtcNow; stop = $false })
$ticker = [powershell]::Create()
[void]$ticker.AddScript({
    param($tick)
    while (-not $tick.stop) {
        for ($i = 0; $i -lt 30 -and -not $tick.stop; $i++) { Start-Sleep -Seconds 1 }
        if ($tick.stop -or $tick.phase -eq '') { continue }
        $min = [int][Math]::Floor(([DateTime]::UtcNow - $tick.since).TotalMinutes)
        $line = 'still {0} ({1} min)' -f $tick.phase, $min
        if ($tick.phase -eq 'downloading') {
            try {
                $got = [int64]0; $size = [int64]0
                foreach ($f in @(Get-DeliveryOptimizationStatus -ErrorAction Stop)) {
                    $have = [int64]$f.BytesFromHttp + [int64]$f.BytesFromPeers + [int64]$f.BytesFromCacheServer
                    if ($f.FileSize -gt 0 -and $have -lt $f.FileSize) {
                        $got += $have; $size += [int64]$f.FileSize
                    }
                }
                if ($size -gt 0) { $line += (': {0:N0} of {1:N0} MB in progress' -f ($got / 1MB), ($size / 1MB)) }
            } catch { }
        }
        [Console]::Out.WriteLine($line)
        [Console]::Out.Flush()
    }
}).AddArgument($tick)
$tickerRun = $ticker.BeginInvoke()

function Stop-Ticker {
    $tick.stop = $true
    try { [void]$ticker.EndInvoke($tickerRun) } catch { }
    $ticker.Dispose()
}

function Set-Phase($phase) {
    $tick.since = [DateTime]::UtcNow
    $tick.phase = $phase
}

try {
    $wanted = @{}
    foreach ($line in [IO.File]::ReadAllLines($Ids)) {
        $id = $line.Trim().ToLowerInvariant()
        if ($id -ne '') { $wanted[$id] = $true }
    }

    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'MiniRMM'
    $searcher = $session.CreateUpdateSearcher()
    Say 'Searching Windows Update...'
    $found = $searcher.Search("IsInstalled=0 and Type='Software' or IsInstalled=0 and Type='Driver'")

    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    $seen = @{}
    foreach ($u in $found.Updates) {
        $id = $u.Identity.UpdateID.ToLowerInvariant()
        if (-not $wanted.ContainsKey($id) -or $u.IsHidden) { continue }
        $seen[$id] = $true
        if ($u.RebootRequired) {
            Say ('Already installed, waiting for a restart: {0}' -f $u.Title)
            $result.items += [ordered]@{ id = $u.Identity.UpdateID; title = $u.Title; result = 2; hresult = ''; phase = 'pending-restart' }
            $result.reboot = $true
            continue
        }
        if (-not $u.EulaAccepted) { $u.AcceptEula() }
        [void]$coll.Add($u)
    }
    foreach ($id in $wanted.Keys) {
        if (-not $seen.ContainsKey($id)) { $result.missing += $id }
    }
    if ($coll.Count -eq 0) {
        Say 'None of the requested updates is still pending.'
        Stop-Ticker
        Write-Result
        exit 0
    }

    $need = @()
    for ($i = 0; $i -lt $coll.Count; $i++) {
        if (-not $coll.Item($i).IsDownloaded) { $need += $coll.Item($i).Title }
    }
    if ($need.Count -gt 0) {
        Say ('Downloading {0} of {1} updates...' -f $need.Count, $coll.Count)
        $downloader = $session.CreateUpdateDownloader()
        # High priority: Delivery Optimization downloads it in the
        # foreground, not throttled like Windows' own background downloads.
        try { $downloader.Priority = 3 } catch { }
        $downloader.Updates = $coll
        Set-Phase 'downloading'
        $dl = $downloader.Download()
        Set-Phase ''
        $result.download = [int]$dl.ResultCode
        Say ('Download finished (result {0}).' -f [int]$dl.ResultCode)
    } else {
        Say 'All updates are already downloaded.'
        $result.download = 2
    }

    $ready = New-Object -ComObject Microsoft.Update.UpdateColl
    for ($i = 0; $i -lt $coll.Count; $i++) {
        $u = $coll.Item($i)
        if ($u.IsDownloaded) {
            [void]$ready.Add($u)
        } else {
            $result.items += [ordered]@{ id = $u.Identity.UpdateID; title = $u.Title; result = 4; hresult = ''; phase = 'download' }
        }
    }
    if ($ready.Count -gt 0) {
        $installer = $session.CreateUpdateInstaller()
        if ($installer.IsBusy) { throw 'another installation is in progress (Windows Update is busy); try again later' }
        try { $installer.ForceQuiet = $true } catch { }
        $installer.AllowSourcePrompts = $false
        $installer.Updates = $ready
        Say ('Installing {0} updates...' -f $ready.Count)
        Set-Phase 'installing'
        $ir = $installer.Install()
        Set-Phase ''
        $result.install = [int]$ir.ResultCode
        $result.reboot = [bool]$ir.RebootRequired
        for ($i = 0; $i -lt $ready.Count; $i++) {
            $r = $ir.GetUpdateResult($i)
            $hr = ''
            if ($r.HResult -ne 0) { $hr = '0x{0:X8}' -f $r.HResult }
            $result.items += [ordered]@{ id = $ready.Item($i).Identity.UpdateID; rev = [int]$ready.Item($i).Identity.RevisionNumber; title = $ready.Item($i).Title; result = [int]$r.ResultCode; hresult = $hr; phase = 'install'; reboot = [bool]$r.RebootRequired }
        }
        Say ('Install finished (result {0}).' -f [int]$ir.ResultCode)
    }
} catch {
    $tick.phase = ''
    $result.error = $_.Exception.Message
    $hr = $_.Exception.HResult
    if ($null -ne $_.Exception.InnerException) { $hr = $_.Exception.InnerException.HResult }
    $result.hresult = '0x{0:X8}' -f $hr
}
Stop-Ticker
Write-Result
