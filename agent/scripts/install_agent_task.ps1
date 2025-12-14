param(
  [Parameter(Mandatory=$true)]
  [string]$ProjectRoot,

  [Parameter(Mandatory=$false)]
  [string]$ApiKey = ""
)

$ErrorActionPreference = "Stop"
$taskName = "SOAR-Agent"

$runScript = Join-Path $ProjectRoot "agent\scripts\run_agent_task.ps1"
if (!(Test-Path $runScript)) {
  throw "run_agent_task.ps1 not found at: $runScript"
}

# Remove existing task if any
try {
  Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
} catch {}

# Create action: powershell.exe -File run_agent_task.ps1 -ProjectRoot ... -ApiKey ...
$arg = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$runScript`" -ProjectRoot `"$ProjectRoot`""
if ($ApiKey -ne "") {
  $arg += " -ApiKey `"$ApiKey`""
}

$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $arg
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries

Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings | Out-Null

Write-Host "✅ Scheduled Task installed cleanly: $taskName"
Write-Host "✅ Wrapper: $runScript"
Write-Host "✅ ProjectRoot: $ProjectRoot"
Write-Host "✅ API key injected: " -NoNewline; Write-Host ($(if ($ApiKey) { "YES" } else { "NO" }))
Write-Host ""
Write-Host "Verify: schtasks /Query /TN `"$taskName`" /V /FO LIST"
Write-Host "Test:   schtasks /Run /TN `"$taskName`""
Write-Host "Logs:   $ProjectRoot\agent\logs\task_agent.log"
