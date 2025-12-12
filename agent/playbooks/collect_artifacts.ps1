# collect_artifacts.ps1
param([string]$outdir = "")

if (-not $outdir) {
    $outdir = "$env:TEMP\soar_artifacts_$(Get-Date -Format yyyyMMddHHmmss)"
}

New-Item -Path $outdir -ItemType Directory -Force | Out-Null

# collect process list, netstat, recent sysmon events (if accessible)
try {
    Get-Process | Select-Object Id, ProcessName, Path, StartTime | Out-File -FilePath (Join-Path $outdir "process_list.txt")
} catch { "failed process list" | Out-File (Join-Path $outdir "process_list.txt") -Append }

try {
    netstat -ano | Out-File -FilePath (Join-Path $outdir "netstat.txt")
} catch { }

# compress
$zip = "$outdir.zip"
Compress-Archive -Path $outdir\* -DestinationPath $zip -Force
Write-Output "Artifacts collected to $zip"
exit 0
