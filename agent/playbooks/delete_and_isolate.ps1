param(
  [string]$targetPath = ""
)

# DRY RUN unless ALLOW_DELETE env var is set to "1"
$allow = $env:ALLOW_DELETE -eq "1"

Write-Output "SOAR Playbook: delete_and_isolate.ps1 called with targetPath=$targetPath"
if ($targetPath -and (Test-Path $targetPath)) {
    if ($allow) {
        Remove-Item -Path $targetPath -Force -ErrorAction SilentlyContinue
        Write-Output "Deleted file $targetPath"
    } else {
        Write-Output "DRY-RUN: would delete $targetPath (set ALLOW_DELETE=1 to actually delete)"
    }
} else {
    Write-Output "Target file not found or empty."
}

Write-Output "DRY-RUN: Would apply isolation firewall rules (demo)."
