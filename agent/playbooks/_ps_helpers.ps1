# _ps_helpers.ps1
param()

function Write-Log {
    param(
        [string]$Level = "INFO",
        [string]$Msg
    )
    $ts = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ss.fffffffK")
    $line = "[{0}] {1} - {2}" -f $ts, $Level, $Msg
    # Write to console
    Write-Output $line
    # Also append to playbook-specific log file in agent/playbooks/logs
    $logDir = Join-Path $PSScriptRoot "logs"
    if (-not (Test-Path $logDir)) { New-Item -Path $logDir -ItemType Directory -Force | Out-Null }
    $logFile = Join-Path $logDir ("playbook_" + (Split-Path -Leaf $MyInvocation.MyCommand.Path) + ".log")
    try {
        Add-Content -Path $logFile -Value $line -ErrorAction SilentlyContinue
    } catch { }
}

function Check-Admin {
    $isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        Write-Log -Level "WARN" -Msg "Script not running elevated. Some actions may fail."
    } else {
        Write-Log -Level "DEBUG" -Msg "Running as admin."
    }
    return $isAdmin
}

# safe param check helper
function Require-Param {
    param(
        [string]$Name,
        $Value
    )
    if ($null -eq $Value -or ($Value -is [string] -and $Value -eq "")) {
        Write-Log -Level "ERROR" -Msg "Missing required parameter: $Name"
        throw "Missing required parameter: $Name"
    }
}
