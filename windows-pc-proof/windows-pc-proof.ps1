<#
  implant-scan plan - proof run on a real Windows PC (safe for a work machine).

  Run in PowerShell from this folder, in this order:
    1.  powershell -NoProfile -ExecutionPolicy Bypass -File .\windows-pc-proof.ps1 -Step checks
    2.  powershell -NoProfile -ExecutionPolicy Bypass -File .\windows-pc-proof.ps1 -Step install
    3.  Sign out of Windows and sign back in. A window should open and ask "scan or skip". Press Enter or s.
    4.  powershell -NoProfile -ExecutionPolicy Bypass -File .\windows-pc-proof.ps1 -Step collect
        (prints everything, writes windows-pc-proof-result.txt, and removes everything step 2 added)

  Optional, only if you agree (touches your SSH agent: it adds and then removes ONE temporary test key,
  never your own keys; it does not change the agent's startup type):
        powershell -NoProfile -ExecutionPolicy Bypass -File .\windows-pc-proof.ps1 -Step ssh

  It never deletes or changes your files, repos, keys or settings, except the test items it creates and removes:
    - a scheduled task "implant-scan selftest" (or, if that needs admin, an HKCU Run value "implant-scan-selftest")
    - the folder %LOCALAPPDATA%\implant-scan-selftest
#>
param([ValidateSet('checks','install','collect','ssh')][string]$Step = 'checks')

$ErrorActionPreference = 'Continue'
$Here   = Split-Path -Parent $MyInvocation.MyCommand.Path
$Scan   = Join-Path (Split-Path -Parent $Here) 'src\implant-scan.mjs'   # the scanner from this repo
$Out    = Join-Path $Here 'windows-pc-proof-result.txt'
$Test   = Join-Path $env:LOCALAPPDATA 'implant-scan-selftest'
$Task   = 'implant-scan selftest'
$RunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$RunVal = 'implant-scan-selftest'

function Log([string]$t) { $t | Tee-Object -FilePath $Out -Append }
function Write-Heading([string]$t)   { Log ''; Log "== $t" }
function Which([string]$c) { $x = Get-Command $c -ErrorAction SilentlyContinue | Select-Object -First 1; if ($x) { $x.Source } else { 'not installed' } }

$Node = Which 'node'
if ($Node -eq 'not installed') { Write-Host 'Node.js is not installed or not on PATH. Install Node 18+ first.' -ForegroundColor Red; exit 1 }
$EmptyRoot = Join-Path $env:TEMP 'implant-scan-emptyroot'
New-Item -ItemType Directory -Force $EmptyRoot | Out-Null

function ScanSystemOnly([string]$filter) {
  # Scans an empty folder, so only the system checks run (processes, network, autostart, editors).
  $lines = & $Node $Scan $EmptyRoot 2>$null
  $code = $LASTEXITCODE
  $hits = $lines | Select-String -Pattern $filter
  if ($hits) { $hits | ForEach-Object { Log ("   " + $_.Line) } } else { Log '   (no matching findings)' }
  return $code
}

if ($Step -eq 'checks') {
  Remove-Item $Out -ErrorAction SilentlyContinue
  Write-Heading 'W0 environment'
  Log ([Environment]::OSVersion.VersionString)
  Log ("PowerShell " + $PSVersionTable.PSVersion.ToString())
  Log ("node " + (& $Node -v) + "  at " + $Node)
  $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  Log ("user " + $env:USERNAME + "  running as admin: " + $admin)
  foreach ($c in 'claude','codex','agy','git','wt') { Log ("{0}: {1}" -f $c, (Which $c)) }

  Write-Heading 'W1 Ed25519 sign/verify with Node built-in crypto'
  Log (& $Node -e "const c=require('crypto'),fs=require('fs');const {publicKey,privateKey}=c.generateKeyPairSync('ed25519');const d=fs.readFileSync(process.argv[1]);const s=c.sign(null,d,privateKey);console.log('valid:',c.verify(null,d,publicKey,s),'| after adding 1 byte:',c.verify(null,Buffer.concat([d,Buffer.from(' ')]),publicKey,s))" $Scan)

  Write-Heading 'W2 the scanner runs on Windows (system checks only, your folders are not scanned)'
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $lines = & $Node $Scan $EmptyRoot 2>$null
  $code = $LASTEXITCODE
  $lines | Select-String 'VERDICT|^\[(HIGH|MEDIUM)\]' | ForEach-Object { Log ("   " + $_.Line) }
  Log ("exit=" + $code + "  seconds=" + [math]::Round($sw.Elapsed.TotalSeconds,1) + "   (0 clean, 1 suspicious, 2 likely infected)")

  Write-Heading 'W4 Mark-of-the-Web (downloaded-from-internet flag): does it survive a Node copy?'
  $f = Join-Path $env:TEMP 'implant-scan-motw.ps1'
  'Write-Host hi' | Set-Content $f
  Set-Content -Path $f -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"
  & $Node -e "const fs=require('fs');fs.copyFileSync(process.argv[1],process.argv[1]+'.copied.ps1');fs.writeFileSync(process.argv[1]+'.written.ps1',fs.readFileSync(process.argv[1]))" $f
  foreach ($x in @($f, "$f.copied.ps1", "$f.written.ps1")) {
    $has = [bool](Get-Item $x -Stream Zone.Identifier -ErrorAction SilentlyContinue)
    Log ("   {0}: flag present = {1}" -f (Split-Path $x -Leaf), $has)
  }
  Remove-Item $f, "$f.copied.ps1", "$f.written.ps1" -ErrorAction SilentlyContinue

  Write-Heading 'W6 quarantine lock with icacls (on a temporary file)'
  $q = Join-Path $env:TEMP 'implant-scan-quarantine-test.js'
  "console.log('x')" | Set-Content $q
  icacls $q /inheritance:r /deny '*S-1-1-0:(RX)' | Out-Null
  Log ("   icacls rc=" + $LASTEXITCODE)
  try { Get-Content $q -ErrorAction Stop | Out-Null; Log '   read while locked: ALLOWED (lock did not work)' } catch { Log '   read while locked: DENIED (lock works)' }
  icacls $q /remove:d '*S-1-1-0' | Out-Null; icacls $q /reset | Out-Null
  try { Get-Content $q -ErrorAction Stop | Out-Null; Log '   read after unlock: ALLOWED (file can be restored)' } catch { Log '   read after unlock: DENIED' }
  Remove-Item $q -Force -ErrorAction SilentlyContinue

  Write-Heading 'W7 git refuses to delete the checked-out branch (temporary repo)'
  if ((Which 'git') -ne 'not installed') {
    $g = Join-Path $env:TEMP ('implant-scan-gittest-' + [guid]::NewGuid().ToString('N').Substring(0,6))
    git init -q -b main $g 2>$null
    git -C $g -c user.name=t -c user.email=t@l commit -q --allow-empty -m a 2>$null
    $r = git -C $g branch -D main 2>&1
    Log ("   " + ($r | Out-String).Trim())
    Remove-Item $g -Recurse -Force -ErrorAction SilentlyContinue
  } else { Log '   git not installed: skipped' }

  Write-Heading 'W5a SSH agent: status only (nothing changed)'
  $svc = Get-Service ssh-agent -ErrorAction SilentlyContinue
  if ($svc) { Log ("   ssh-agent service: status=" + $svc.Status + "  startup=" + $svc.StartType) } else { Log '   ssh-agent service: not present' }
  if ((Which 'ssh-add') -ne 'not installed') { ssh-add -l 2>&1 | Out-Null; Log ("   ssh-add -l rc=" + $LASTEXITCODE + "   (0 = keys loaded, 1 = agent running but empty, 2 = agent not reachable)") }

  Log ''
  Log "Checks done. Next: -Step install, then sign out and sign back in."
}

if ($Step -eq 'install') {
  Write-Heading 'W3 install the test start-up item'
  New-Item -ItemType Directory -Force $Test | Out-Null
  $window = Join-Path $Test 'window-test.ps1'
  $result = Join-Path $Test 'window-result.txt'

  # What the window does: the same question the real tool will ask, plus what it can see.
  @"
`$r = '$result'
"start-up item ran: " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') | Set-Content '$Test\login-ran.txt'
"started: " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') | Set-Content `$r
"host: " + `$Host.Name + "   WT_SESSION set: " + [bool]`$env:WT_SESSION | Add-Content `$r
foreach (`$c in 'node','claude','codex','agy','git') { `$x = Get-Command `$c -ErrorAction SilentlyContinue | Select-Object -First 1; "{0} on PATH: {1}" -f `$c, `$(if (`$x) { `$x.Source } else { 'MISSING' }) | Add-Content `$r }
"node recorded at install: $Node  exists: " + (Test-Path '$Node') | Add-Content `$r
`$s = Get-Service ssh-agent -ErrorAction SilentlyContinue; "ssh-agent: " + `$(if (`$s) { [string]`$s.Status } else { 'not present' }) | Add-Content `$r
foreach (`$d in 'Desktop','Documents','Downloads') { `$p = Join-Path `$env:USERPROFILE `$d; try { Get-ChildItem `$p -ErrorAction Stop | Out-Null; "read `${d}: ok" | Add-Content `$r } catch { "read `${d}: DENIED or missing" | Add-Content `$r } }
Write-Host ''
Write-Host 'Start implant scan now?  [Enter] = scan  |  s = skip      (self-test, closes in 60 s)'
`$ans = 'timeout (no key pressed)'
`$end = (Get-Date).AddSeconds(60)
while ((Get-Date) -lt `$end) { if ([Console]::KeyAvailable) { `$k = [Console]::ReadKey(`$true); `$ans = `$(if (`$k.Key -eq 'Enter') { 'Enter (scan)' } elseif (`$k.KeyChar -eq 's') { 's (skip)' } else { 'other key: ' + `$k.KeyChar }); break }; Start-Sleep -Milliseconds 200 }
"answer: " + `$ans | Add-Content `$r
"done: " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') | Add-Content `$r
Write-Host ('Recorded: ' + `$ans + '. You can close this window.')
Start-Sleep -Seconds 5
"@ | Set-Content -Encoding UTF8 $window

  # A script that does not parse never runs at all, so check it now rather than after a sign-out.
  $perr = $null
  [void][Management.Automation.Language.Parser]::ParseFile($window, [ref]$null, [ref]$perr)
  if ($perr) {
    $perr | ForEach-Object { Log ("   PARSE ERROR line " + $_.Extent.StartLineNumber + ": " + $_.Message) }
    Log '   window-test.ps1 does not parse: nothing installed.'
    exit 1
  }
  Log '   window-test.ps1 parses: OK'

  # The start-up item opens the visible question window directly (no hidden window: "WindowStyle Hidden" is a malware marker).
  # On Windows 11 a console program opens in Windows Terminal when that is the default terminal app.
  $cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$window`""
  schtasks /Create /F /SC ONLOGON /IT /TN $Task /TR $cmd 2>&1 | ForEach-Object { Log ("   " + $_) }
  if ($LASTEXITCODE -eq 0) {
    Log '   method: scheduled task at logon (worked without needing anything else)'
    'task' | Set-Content (Join-Path $Test 'method.txt')
    schtasks /Query /TN $Task /FO LIST /V 2>$null | Select-String 'TaskName|Task To Run|Logon Mode|Run As User' | ForEach-Object { Log ("   " + $_.Line.Trim()) }
  } else {
    Log '   scheduled task failed (often needs admin) -> using the fallback: HKCU Run value (no admin needed)'
    Set-ItemProperty $RunKey -Name $RunVal -Value $cmd
    'run' | Set-Content (Join-Path $Test 'method.txt')
    Log ("   HKCU Run value set: " + (Get-ItemProperty $RunKey -Name $RunVal).$RunVal)
  }

  Write-Heading 'W3b does the scanner flag our start-up item? (system checks only)'
  [void](ScanSystemOnly 'scheduled-task|autostart|implant-scan')
  Log ''
  Log 'Installed. Now sign out of Windows and sign back in. A window should ask "scan or skip"; press Enter or s.'
  Log 'Then run: -Step collect'
}

if ($Step -eq 'collect') {
  Write-Heading 'W3c result of the sign-in test'
  $method = Get-Content (Join-Path $Test 'method.txt') -ErrorAction SilentlyContinue
  Log ("   start-up method used: " + $(if ($method) { $method } else { 'unknown (was -Step install run?)' }))
  foreach ($f in 'login-ran.txt','window-result.txt') {
    $p = Join-Path $Test $f
    if (Test-Path $p) { Log ("   --- " + $f); Get-Content $p | ForEach-Object { Log ("   " + $_) } } else { Log ("   --- " + $f + ": NOT FOUND (that step did not run)") }
  }
  Write-Heading 'cleanup: removing everything -Step install added'
  schtasks /Delete /F /TN $Task 2>$null | Out-Null
  Log ("   scheduled task removed / absent: " + (-not [bool](schtasks /Query /TN $Task 2>$null)))
  Remove-ItemProperty $RunKey -Name $RunVal -ErrorAction SilentlyContinue
  Log ("   HKCU Run value removed / absent: " + (-not [bool](Get-ItemProperty $RunKey -Name $RunVal -ErrorAction SilentlyContinue)))
  # Windows keeps a Task Manager "Startup apps" on/off flag for a Run value: remove it too, or it is left behind
  $Approved = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
  Remove-ItemProperty $Approved -Name $RunVal -ErrorAction SilentlyContinue
  Log ("   Startup apps flag removed / absent: " + (-not [bool](Get-ItemProperty $Approved -Name $RunVal -ErrorAction SilentlyContinue)))
  Remove-Item $Test -Recurse -Force -ErrorAction SilentlyContinue
  Log ("   test folder removed: " + (-not (Test-Path $Test)))
  Log ''
  Log ("All results are in: " + $Out + "  - send this file back.")
}

if ($Step -eq 'ssh') {
  Write-Heading 'W5b OPTIONAL SSH agent test (one temporary key; your keys are not touched)'
  $svc = Get-Service ssh-agent -ErrorAction SilentlyContinue
  if (-not $svc -or $svc.Status -ne 'Running') { Log '   ssh-agent is not running, so nothing was changed. (Starting it would change a system setting; not done.)'; exit 0 }
  $k = Join-Path $env:TEMP ('implant-scan-testkey-' + [guid]::NewGuid().ToString('N').Substring(0,6))
  ssh-keygen -q -t ed25519 -C implant-scan-selftest -f $k -N '""' 2>$null | Out-Null
  if (-not (Test-Path $k)) { ssh-keygen -q -t ed25519 -C implant-scan-selftest -f $k -N "" 2>$null | Out-Null }
  ssh-add $k 2>&1 | Out-Null
  Log ("   test key in agent after add: " + [bool]((ssh-add -l 2>$null) -match 'implant-scan-selftest'))
  # The agent runs as LocalSystem and locks this key to SYSTEM: the user can see it exists but cannot list it
  # (listing gives "access denied", which must not be read as "no keys stored").
  $store = 'HKCU:\Software\OpenSSH\Agent\Keys'
  $exists = Test-Path $store
  $readable = $true; try { Get-ChildItem $store -ErrorAction Stop | Out-Null } catch { $readable = $false }
  Log ("   agent key store HKCU\Software\OpenSSH\Agent\Keys exists: " + $exists + "  readable by you: " + $readable + "   (exists = keys are kept across reboots; not readable = locked to SYSTEM)")
  $tl = ssh-add -t 60 $k 2>&1 | Out-String
  Log ("   ssh-add -t 60 (key with a time limit) rc=" + $LASTEXITCODE + "   (0 = supported)  " + $tl.Trim())
  ssh-add -d "$k.pub" 2>&1 | Out-Null
  Log ("   test key removed again: " + (-not [bool]((ssh-add -l 2>$null) -match 'implant-scan-selftest')))
  Remove-Item $k, "$k.pub" -Force -ErrorAction SilentlyContinue
}
