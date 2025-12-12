param([string]$ip = "")

if (-not $ip) {
    Write-Output "Missing ip argument"
    exit 2
}

try {
    # Add firewall rule for this remote IP (blocks incoming from that IP)
    New-NetFirewallRule -DisplayName "Block_IP_$ip" -Direction Inbound -Action Block -RemoteAddress $ip -Protocol Any -ErrorAction Stop
    Write-Output "Firewall rule added to block $ip"
    exit 0
} catch {
    Write-Output "Failed to add firewall rule: $_"
    exit 2
}
