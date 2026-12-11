param(
    [Parameter(Mandatory=$true)][string]$RunId
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

if ($RunId -notmatch '^T07H0[123]W100[A-F0-9]{8}W$') {
    throw 'Invalid run ID'
}

$rule = "BKK_T07_H_$RunId"
$task = $rule
$exe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"

$dir = "C:\BKK_Experiments\T07\results\$RunId"
New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null

$stdout = Join-Path $dir 'replay_stdout.txt'
$stderr = Join-Path $dir 'replay_stderr.txt'

function Utc {
    [DateTime]::UtcNow.ToString('o')
}

function Probe {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $pending = $client.ConnectAsync('10.20.20.10', 12201)
        if ($pending.Wait(1500)) {
            return $client.Connected
        }
        return $false
    }
    catch {
        return $false
    }
    finally {
        $client.Dispose()
    }
}

function Remove-ExperimentRule {
    if (Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue) {
        Remove-NetFirewallRule -Name $rule -ErrorAction Stop
    }
}

$event = [ordered]@{
    target = '10.20.20.10:12201'
    method = 'Windows outbound block'
    rule_name = $rule
    probe_before = (Probe)
    probe_during = $null
    probe_after = $null
}

if (!$event.probe_before) {
    throw 'TCP preflight failed'
}

$service = Get-CimInstance Win32_Service -Filter "Name='nxlog'"

if ($service.State -ne 'Running') {
    throw 'NXLog not running'
}

$event['nxlog_pid_before'] = $service.ProcessId

if (Get-NetFirewallRule -Name 'BKK_T07_H_*' -ErrorAction SilentlyContinue) {
    throw 'Existing experiment firewall rule'
}

$cleanup = "Get-NetFirewallRule -Name '$rule' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"

$encoded = [Convert]::ToBase64String(
    [Text.Encoding]::Unicode.GetBytes($cleanup)
)

$action = New-ScheduledTaskAction -Execute $exe -Argument "-NoProfile -NonInteractive -EncodedCommand $encoded"

$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(180)

$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable

Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Settings $settings -User SYSTEM -RunLevel Highest | Out-Null

$child = $null

try {
    $command = @"
`$ErrorActionPreference = 'Stop'
`$ProgressPreference = 'SilentlyContinue'
& 'C:\BKK_Experiments\T07\scripts\replay_windows.ps1' -RunId '$RunId' -Count 18000 -Rate 100 6>&1 | ForEach-Object { [string]`$_ }
if (!`$?) { exit 1 }
exit 0
"@

    $encodedReplay = [Convert]::ToBase64String(
        [Text.Encoding]::Unicode.GetBytes($command)
    )

    $clock = [Diagnostics.Stopwatch]::StartNew()

    Write-Output ('WrapperStartUTC: ' + (Utc))

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encodedReplay"
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $child = [System.Diagnostics.Process]::Start($psi)

    $stdoutTask = $child.StandardOutput.ReadToEndAsync()
    $stderrTask = $child.StandardError.ReadToEndAsync()

    while ($clock.Elapsed.TotalSeconds -lt 60) {
        if ($child.HasExited) { throw 'Replay ended early' }
        Start-Sleep -Milliseconds 100
    }

    New-NetFirewallRule -Name $rule -DisplayName $rule `
        -Direction Outbound -Action Block `
        -Protocol TCP -RemoteAddress 10.20.20.10 `
        -RemotePort 12201 -Profile Any | Out-Null

    $blocked = $clock.Elapsed.TotalSeconds

    $event['blocked_utc'] = Utc
    $event['block_offset_s'] = $blocked
    $event['probe_during'] = Probe

    Write-Output ('OUTAGE START: ' + $event.blocked_utc)

    while ($clock.Elapsed.TotalSeconds -lt ($blocked + 58.5)) {
        if ($child.HasExited) { throw 'Replay ended early' }
        Start-Sleep -Milliseconds 100
    }

    Remove-ExperimentRule

    $event['restored_utc'] = Utc
    $event['outage_seconds'] = $clock.Elapsed.TotalSeconds - $blocked
    $event['probe_after'] = Probe

    Write-Output ('OUTAGE END: ' + $event.restored_utc)

    if (!$child.WaitForExit(120000)) {
        throw 'Replay completion timeout'
    }

    $child.Refresh()

    $exitCode = $child.ExitCode

    [IO.File]::WriteAllText(
        $stdout, $stdoutTask.Result
    )

    [IO.File]::WriteAllText(
        $stderr, $stderrTask.Result
    )

    $event['replay_exit_code'] = $exitCode
    $event['restore_command_lead_s'] = 1.5

    Write-Output ('ReplayExitCode: ' + $exitCode)

    Get-Content -LiteralPath $stdout -Encoding UTF8

    Write-Output ('WrapperEndUTC: ' + (Utc))

    if ($exitCode -ne 0) {
        Get-Content -LiteralPath $stderr
        throw 'Replay process failed'
    }
}
finally {
    Remove-ExperimentRule

    $event['rule_removed'] = -not [bool](
        Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue
    )

    if ($event.rule_removed) {
        Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    }

    if ($child -and !$child.HasExited) {
        Stop-Process -Id $child.Id -ErrorAction SilentlyContinue
    }

    $service = Get-CimInstance Win32_Service -Filter "Name='nxlog'"

    $event['nxlog_pid_after'] = $service.ProcessId
    $event['nxlog_state_after'] = $service.State

    Write-Output ('OutageJSON: ' + ($event | ConvertTo-Json -Compress))
}
