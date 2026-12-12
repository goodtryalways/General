#Requires -Version 5.1
<#
.SYNOPSIS
  Read-only collector and analyzer for QAS Pro Server 7.25 and Experian Electronic Updates stopping on Sundays.
.NOTES
  No WinRM, no prompts, no Python. Output is CSV plus Analysis-Summary.txt.
  The script never starts, stops, or changes any service, setting, or file outside OutputRoot.
  Application logs and config files are only read; copies and extracts go into OutputRoot.
  Every output file rolls to a new numbered file (name1.csv, name2.csv ...) when it reaches MaxFileMB.
#>

# ===================== CONFIG BLOCK =====================
$ServiceNames      = @('QAS Pro Server 7.25','Experian Electronic Updates')   # display names or short names
$RunUntilHour      = 7          # script exits at this hour (24h, local time)
$MaxRunHours       = 7          # safety cap in case of clock issues
$PollSeconds       = 15         # snapshot interval in seconds
$ProcessLookback   = 120        # seconds before a stop to look for related activity
$MaxFileMB         = 100        # when a file reaches this size, a new numbered file is started
$LogLinesBefore    = 40         # application log lines kept before each stop
$OutputRoot        = 'D:\Logs\QASProMonitor'   # placeholder: change to a real path
$AppLogFolders     = @('D:\ElectronicUpdates\Logs')                 # newest file in the folder is read
$AppLogFiles       = @('D:\QAS\QAS Pro Web\logs.txt')              # single files
$AppConfigFiles    = @('D:\QAS\QAS Pro Web\qawserve.ini')          # copied for reference, never changed
$SuspectNames      = @('MsMpEng','MpCmdRun','MsSense','NisSrv','QualysAgent','agent','salt-minion','splunkd','splunk-optimize','FlexNet','ndtask','amazon-ssm-agent','ssm-agent-worker','vmtoolsd','TrustedInstaller','TiWorker','wuauclt','MoUsoCoreWorker','datadogagent','trace-agent','process-agent','security-agent','system-probe')
$EventLogs         = @('System','Application','Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-TaskScheduler/Operational')
# Defender event IDs used below: 1000/1001/1002 scan start/finish/stop, 1116-1119 detection, 5007 setting changed
# ========================================================

$ErrorActionPreference = 'Continue'
$start   = Get-Date
$endTime = (Get-Date -Hour $RunUntilHour -Minute 0 -Second 0)
if ($endTime -le $start) { $endTime = $start.AddHours($MaxRunHours) }
if ($endTime -gt $start.AddHours($MaxRunHours)) { $endTime = $start.AddHours($MaxRunHours) }

$out = Join-Path $OutputRoot ($env:COMPUTERNAME + '_' + $start.ToString('yyyyMMdd_HHmmss'))
New-Item -ItemType Directory -Path $out -Force | Out-Null

# ---- Rolling writers: base name -> current numbered file ----
$script:fileIndex = @{}
function Get-CurrentFile([string]$baseName, [string]$ext) {
  if (-not $script:fileIndex.ContainsKey($baseName)) { $script:fileIndex[$baseName] = 1 }
  $path = Join-Path $out ($baseName + $script:fileIndex[$baseName] + $ext)
  if ((Test-Path $path) -and ((Get-Item $path).Length -ge ($MaxFileMB * 1MB))) {
    $script:fileIndex[$baseName]++
    $path = Join-Path $out ($baseName + $script:fileIndex[$baseName] + $ext)
  }
  return $path
}
function Write-Csv($baseName, $obj) {
  if ($null -eq $obj) { return }
  for ($try = 1; $try -le 3; $try++) {
    try { $obj | Export-Csv (Get-CurrentFile $baseName '.csv') -NoTypeInformation -Append -ErrorAction Stop; return }
    catch {
      if ($try -eq 3) { Write-Err "Could not write $baseName : $($_.Exception.Message)" }
      else { Start-Sleep -Milliseconds 500 }
    }
  }
}
function Write-Err($m) { try { "$(Get-Date -Format s) $m" | Add-Content -Path (Get-CurrentFile 'Collector-Errors' '.txt') -ErrorAction Stop } catch { } }

function Get-RollingCsv([string]$baseName) {
  # read back all numbered files of one base name, in order
  Get-ChildItem -Path $out -Filter ($baseName + '*.csv') -ErrorAction SilentlyContinue |
    Sort-Object { [int](($_.BaseName) -replace '^\D+','') } | ForEach-Object { Import-Csv $_.FullName }
}

# Resolve the two services to their short names and process IDs
$targets = @()
foreach ($n in $ServiceNames) {
  $s = Get-CimInstance Win32_Service -Filter "Name='$n' OR DisplayName='$n'" -ErrorAction SilentlyContinue
  if ($s) { $targets += $s } else { Write-Err "Service not found: $n" }
}
$targetPids = @{}
foreach ($t in $targets) { if ($t.ProcessId -gt 0) { $targetPids[[int]$t.ProcessId] = $t.Name } }

# Static details once: accounts, paths, recovery options, config file copies (read-only)
foreach ($t in $targets) { Write-Csv 'ServiceDetails' ($t | Select-Object Name,DisplayName,StartMode,StartName,PathName,State,ProcessId) }
foreach ($t in $targets) {
  try { sc.exe qfailure $t.Name | Out-File (Join-Path $out ('Recovery_' + $t.Name + '.txt')) } catch { Write-Err $_ }
}
foreach ($cf in $AppConfigFiles) {
  try {
    if (Test-Path $cf) { Copy-Item -Path $cf -Destination (Join-Path $out ('Config_' + (Split-Path $cf -Leaf) + '.txt')) -ErrorAction Stop }
    else { Write-Err "Config file not found: $cf" }
  } catch { Write-Err "Config copy failed $cf : $($_.Exception.Message)" }
}

# Live WMI process start and stop events (read-only subscription, removed when script exits)
$null = Register-WmiEvent -Query "SELECT * FROM Win32_ProcessStartTrace" -SourceIdentifier 'ProcStart' -ErrorAction SilentlyContinue
$null = Register-WmiEvent -Query "SELECT * FROM Win32_ProcessStopTrace"  -SourceIdentifier 'ProcStop'  -ErrorAction SilentlyContinue

$lastState = @{}
$stops = New-Object System.Collections.ArrayList

function Save-ProcessEvents {
  foreach ($id in 'ProcStart','ProcStop') {
    foreach ($e in @(Get-Event -SourceIdentifier $id -ErrorAction SilentlyContinue)) {
      $n = $e.SourceEventArgs.NewEvent
      Write-Csv 'ProcessEvents' ([pscustomobject]@{
        Time=$e.TimeGenerated.ToString('s'); Type=$id; ProcessName=$n.ProcessName
        ProcessId=$n.ProcessID; ParentPid=$n.ParentProcessID; ExitStatus=$n.ExitStatus })
      Remove-Event -EventIdentifier $e.EventIdentifier -ErrorAction SilentlyContinue
    }
  }
}

# Read the tail of an application log without locking or changing it
function Get-AppLogTail([string]$path, [int]$lines) {
  try {
    $fs = New-Object IO.FileStream($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    $sr = New-Object IO.StreamReader($fs)
    $q  = New-Object System.Collections.Queue
    while (-not $sr.EndOfStream) { $q.Enqueue($sr.ReadLine()); if ($q.Count -gt $lines) { $null = $q.Dequeue() } }
    $sr.Close(); $fs.Close()
    return $q.ToArray()
  } catch { Write-Err "Cannot read $path : $($_.Exception.Message)"; return @() }
}
function Get-AppLogPaths {
  $paths = @()
  foreach ($f in $AppLogFolders) {
    if (Test-Path $f) { $paths += (Get-ChildItem -Path $f -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName }
    else { Write-Err "Log folder not found: $f" }
  }
  foreach ($f in $AppLogFiles) { if (Test-Path $f) { $paths += $f } else { Write-Err "Log file not found: $f" } }
  $paths | Where-Object { $_ }
}

Write-Host "Collecting until $endTime. Output: $out"

while ((Get-Date) -lt $endTime) {
  $now = Get-Date

  # 1. State of the two services, stop detection, application log lines at the stop
  foreach ($n in $ServiceNames) {
    $s = Get-CimInstance Win32_Service -Filter "Name='$n' OR DisplayName='$n'" -ErrorAction SilentlyContinue
    if (-not $s) { continue }
    Write-Csv 'ServiceSnapshots' ([pscustomobject]@{ Time=$now.ToString('s'); Service=$s.Name; State=$s.State; ProcessId=$s.ProcessId; ExitCode=$s.ExitCode })
    if ($s.ProcessId -gt 0) { $targetPids[[int]$s.ProcessId] = $s.Name }
    $prev = $lastState[$s.Name]
    if ($prev -eq 'Running' -and $s.State -ne 'Running') {
      $null = $stops.Add([pscustomobject]@{ Time=$now; Service=$s.Name; From=$prev; To=$s.State; ExitCode=$s.ExitCode })
      foreach ($lp in (Get-AppLogPaths)) {
        $i = 0
        foreach ($line in (Get-AppLogTail $lp $LogLinesBefore)) {
          $i++
          Write-Csv 'AppLogLines' ([pscustomobject]@{ StopTime=$now.ToString('s'); Service=$s.Name; LogFile=$lp; LineNo=$i; Line=$line })
        }
      }
    }
    $lastState[$s.Name] = $s.State
  }

  # 2. Snapshot of the target processes and suspect agents
  foreach ($p in (Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
    $base = [IO.Path]::GetFileNameWithoutExtension($p.Name)
    if ($targetPids.ContainsKey([int]$p.ProcessId) -or ($SuspectNames -contains $base)) {
      $gp = Get-Process -Id $p.ProcessId -ErrorAction SilentlyContinue
      Write-Csv 'ProcessSnapshots' ([pscustomobject]@{
        Time=$now.ToString('s'); Name=$p.Name; ProcessId=$p.ProcessId; ParentPid=$p.ParentProcessId
        WorkingSetMB=[math]::Round($p.WorkingSetSize/1MB,1); Handles=$p.HandleCount; Threads=$p.ThreadCount
        CPUSeconds=$(if($gp){[math]::Round($gp.CPU,1)}else{''}); CommandLine=$p.CommandLine })
    }
  }

  # 3. Network connections of the two services, including remote IPs
  foreach ($c in (Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $targetPids.ContainsKey([int]$_.OwningProcess) })) {
    Write-Csv 'NetworkConnections' ([pscustomobject]@{
      Time=$now.ToString('s'); Service=$targetPids[[int]$c.OwningProcess]; ProcessId=$c.OwningProcess
      LocalAddress=$c.LocalAddress; LocalPort=$c.LocalPort; RemoteAddress=$c.RemoteAddress; RemotePort=$c.RemotePort; State=$c.State })
  }

  # 4. Save live process start and stop events
  Save-ProcessEvents
  Start-Sleep -Seconds $PollSeconds
}

Save-ProcessEvents
Unregister-Event -SourceIdentifier 'ProcStart' -ErrorAction SilentlyContinue
Unregister-Event -SourceIdentifier 'ProcStop'  -ErrorAction SilentlyContinue

# ================= Event log collection for the window =================
$allLogs = foreach ($log in $EventLogs) {
  try {
    Get-WinEvent -FilterHashtable @{ LogName=$log; StartTime=$start; EndTime=(Get-Date) } -ErrorAction Stop |
      Select-Object @{n='Time';e={$_.TimeCreated.ToString('s')}}, @{n='Log';e={$log}}, Id, ProviderName, LevelDisplayName,
        @{n='Message';e={($_.Message -replace '\r?\n',' ')}}
  } catch { Write-Err "Log $log : $($_.Exception.Message)" }
}
foreach ($row in $allLogs) { Write-Csv 'EventLogs' $row }
foreach ($row in $stops)   { Write-Csv 'DetectedStops' $row }

# ================= Analysis =================
$sum = New-Object System.Collections.ArrayList
function Add-Line($t) { $null = $sum.Add($t) }
Add-Line "Analysis for $env:COMPUTERNAME, window $($start) to $(Get-Date)"
Add-Line "Services watched: $($ServiceNames -join ', ')"
Add-Line ''

$procEvents = @(Get-RollingCsv 'ProcessEvents')
$netRows    = @(Get-RollingCsv 'NetworkConnections')
$appLines   = @(Get-RollingCsv 'AppLogLines')
$procRowsAll = @(Get-RollingCsv 'ProcessSnapshots')

$scm = @($allLogs | Where-Object { $_.ProviderName -eq 'Service Control Manager' -and $_.Id -in 7031,7034,7036,7040,7023,7024,7043 })
$crashEvents = @($allLogs | Where-Object { $_.ProviderName -in 'Application Error','Windows Error Reporting','.NET Runtime' })

if ($stops.Count -eq 0 -and -not ($scm | Where-Object { $_.Message -match 'stopped|terminated' })) {
  Add-Line 'RESULT: No service stop was detected in this window.'
}

foreach ($st in $stops) {
  Add-Line "=== STOP: $($st.Service) went from $($st.From) to $($st.To) at about $($st.Time.ToString('s')) (exit code $($st.ExitCode)) ==="
  $win0 = $st.Time.AddSeconds(-$ProcessLookback); $win1 = $st.Time.AddSeconds($PollSeconds + 5)
  $reasons = @()

  # Service Control Manager wording for this service
  $scmNear = @($scm | Where-Object { [datetime]$_.Time -ge $win0 -and [datetime]$_.Time -le $win1 -and $_.Message -match [regex]::Escape($st.Service) })
  foreach ($e in $scmNear) { Add-Line "  SCM event $($e.Id) at $($e.Time): $($e.Message)" }
  if ($scmNear | Where-Object { $_.Id -in 7031,7034 }) { $reasons += 'Service terminated unexpectedly (SCM 7031/7034): the process died, it was not a normal stop request.' }
  if ($scmNear | Where-Object { $_.Id -eq 7036 -and $_.Message -match 'stopped' }) { $reasons += 'A normal stop was recorded (SCM 7036): something sent a stop request.' }

  # Crash evidence
  $crash = @($crashEvents | Where-Object { [datetime]$_.Time -ge $win0 -and [datetime]$_.Time -le $win1 })
  foreach ($e in $crash) { Add-Line "  Crash event $($e.Id) at $($e.Time): $($e.Message)" }
  if ($crash.Count) { $reasons += 'Application crash or exception logged at the same time: look at the faulting module in the event above.' }

  # Defender: scan start or stop, detections, setting changes
  $def = @($allLogs | Where-Object { $_.Log -like '*Defender*' -and [datetime]$_.Time -ge $win0 -and [datetime]$_.Time -le $win1 })
  foreach ($e in $def) { Add-Line "  Defender event $($e.Id) at $($e.Time): $($e.Message)" }
  if ($def | Where-Object { $_.Id -in 1000,1001,1002 }) { $reasons += 'Defender scan activity right around the stop (scan start, finish or stop event).' }
  if ($def | Where-Object { $_.Id -in 1116,1117,1118,1119,5007 }) { $reasons += 'Defender detection, action or settings change near the stop: possible antivirus interference.' }

  # Scheduled tasks started around the stop
  $tasks = @($allLogs | Where-Object { $_.Log -like '*TaskScheduler*' -and $_.Id -in 100,129,200 -and [datetime]$_.Time -ge $win0 -and [datetime]$_.Time -le $win1 })
  foreach ($e in $tasks) { Add-Line "  Scheduled task event $($e.Id) at $($e.Time): $($e.Message)" }
  if ($tasks.Count) { $reasons += 'A scheduled task started just before the stop: check which task and what it runs.' }

  # Scan or agent processes (Defender, Qualys, Datadog, Splunk, Salt, FlexNet, SSM) started or stopped just before
  $susp = @($procEvents | Where-Object { [datetime]$_.Time -ge $win0 -and [datetime]$_.Time -le $win1 -and ($SuspectNames -contains ([IO.Path]::GetFileNameWithoutExtension($_.ProcessName))) })
  foreach ($e in $susp) { Add-Line "  Suspect process $($e.Type) $($e.ProcessName) pid $($e.ProcessId) parent $($e.ParentPid) at $($e.Time)" }
  $started = @($susp | Where-Object { $_.Type -eq 'ProcStart' })
  if ($started.Count) { $reasons += 'A monitoring, security or update agent process started just before the stop (possible scan or job start): ' + (($started.ProcessName | Sort-Object -Unique) -join ', ') }

  # The other Experian service at about the same time
  $others = @($scm | Where-Object { [datetime]$_.Time -ge $win0 -and [datetime]$_.Time -le $win1 -and $_.Message -notmatch [regex]::Escape($st.Service) -and $_.Message -match 'Experian Electronic Updates|QAS Pro' })
  foreach ($e in $others) { Add-Line "  Other Experian service event $($e.Id) at $($e.Time): $($e.Message)" }
  if ($others.Count) { $reasons += 'The other Experian service changed state at about the same time: the two services may be linked.' }

  # Exit status of the service process
  $exit = @($procEvents | Where-Object { $_.Type -eq 'ProcStop' -and $targetPids.ContainsKey([int]$_.ProcessId) -and [datetime]$_.Time -ge $win0 -and [datetime]$_.Time -le $win1 })
  foreach ($e in $exit) {
    Add-Line "  Service process $($e.ProcessName) pid $($e.ProcessId) exited at $($e.Time) with exit status $($e.ExitStatus)"
    if ($e.ExitStatus -ne 0) { $reasons += "Process exit status $($e.ExitStatus): a non-zero value points to a crash or a forced kill, not a clean shutdown." }
  }

  # Application log lines kept at the moment of this stop: show error-like lines
  $mine = @($appLines | Where-Object { $_.StopTime -eq $st.Time.ToString('s') -and $_.Service -eq $st.Service })
  $bad  = @($mine | Where-Object { $_.Line -match 'error|fail|exception|fatal|terminat|abort|shutdown|stopping|timeout|access denied|out of memory' })
  foreach ($b in ($bad | Select-Object -Last 10)) { Add-Line "  App log ($(Split-Path $b.LogFile -Leaf)): $($b.Line)" }
  if ($bad.Count) { $reasons += 'The application log has error or shutdown lines just before the stop: see the App log lines above and the AppLogLines files.' }
  elseif ($mine.Count) { Add-Line '  Application logs show no error or shutdown wording in the last lines before the stop (check the AppLogLines files).' }

  # Remote IPs connected to the service just before the stop
  $remote = @($netRows | Where-Object { [datetime]$_.Time -ge $win0 -and [datetime]$_.Time -le $st.Time -and $_.Service -eq $st.Service -and $_.RemoteAddress -notin '0.0.0.0','::','127.0.0.1','::1' } | Select-Object -ExpandProperty RemoteAddress -Unique)
  if ($remote.Count) { Add-Line "  Remote IPs connected to this service in the $ProcessLookback seconds before the stop: $($remote -join ', ')" }

  # Resource trend of the service process
  $trend = @($procRowsAll | Where-Object { $targetPids.ContainsKey([int]$_.ProcessId) -and $targetPids[[int]$_.ProcessId] -eq $st.Service -and [datetime]$_.Time -le $st.Time } | Select-Object -Last 20)
  if ($trend.Count -ge 5) {
    $first = [double]$trend[0].WorkingSetMB; $last = [double]$trend[-1].WorkingSetMB
    if ($last -gt ($first * 1.5)) { $reasons += "Memory grew from $first MB to $last MB before the stop: possible memory pressure or leak." }
  }

  Add-Line ''
  if ($reasons.Count) { Add-Line 'MOST LIKELY REASONS (strongest evidence first):'; $i = 1; foreach ($r in $reasons) { Add-Line "  $i. $r"; $i++ } }
  else { Add-Line 'No clear cause found in the captured data. Check the raw CSV files and consider enabling process creation auditing for the next run.' }
  Add-Line ''
}

$sum | Out-File (Join-Path $out 'Analysis-Summary.txt') -Encoding utf8
Write-Host "Done. See $(Join-Path $out 'Analysis-Summary.txt')"