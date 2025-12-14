$ErrorActionPreference = "Stop"
$taskName = "SOAR-Agent"
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
Write-Host "✅ Removed Scheduled Task: $taskName"
