# revert_isolation.ps1
try {
    # remove rules created by isolate (heuristic: name starts with SOAR-Isolate)
    Get-NetFirewallRule -DisplayName "SOAR-Isolate-*" | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    Get-NetFirewallRule -DisplayName "SOAR-Block-*" | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    Write-Output "Reverted isolation / removed SOAR firewall rules."
    exit 0
} catch {
    Write-Error "Revert failed: $_"
    exit 1
}
