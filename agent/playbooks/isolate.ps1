<#
  isolate.ps1 - Safe isolate playbook
  Usage:
    -File isolate.ps1 -pid 1234
    -File isolate.ps1 -image "notepad.exe"
  IMPORTANT: Do NOT use variable names 'pid' or 'PID' inside this script.
#>

[CmdletBinding()]
param(
  [Alias("pid","process_id")]
  [int]$TargetPid = 0,

  [Alias("image")]
  [string]$TargetImage = ""
)

function Log {
  param([string]$msg)
  $t = (Get-Date).ToString("o")
  # build the output string outside of interpolation to avoid parser issues
  $out = "[isolate.ps1] " + $t + " - " + $msg
  Write-Output $out
}

function DumpException {
  param($ex)
  try {
    $msg = $ex.Exception.Message
  } catch {
    $msg = $ex.ToString()
  }
  try {
    $stack = $ex.Exception.StackTrace
  } catch {
    $stack = $null
  }

  Log ("Unexpected error message: " + $msg)
  if ($null -ne $stack -and $stack -ne "") {
    Log ("StackTrace: " + $stack)
  }

  # Full exception object as multi-line string
  $full = ($ex | Out-String)
  Log ("Full exception object: " + $full.Trim())
}

try {
  # Diagnostic header
  Log ("Script invoked.")
  # Log PSBoundParameters safely
  if ($PSBoundParameters.Count -gt 0) {
    $boundText = ($PSBoundParameters | Out-String).Trim()
    Log ("PSBoundParameters: " + $boundText)
  } else {
    Log ("PSBoundParameters: (none)")
  }

  Log ("Automatic $PID value: " + $PID)

  if (($TargetPid -eq 0) -and ([string]::IsNullOrWhiteSpace($TargetImage))) {
    Log ("No TargetPid or TargetImage provided. Exiting with code 2.")
    exit 2
  }

  $candidates = @()

  if ($TargetPid -ne 0) {
    try {
      $proc = Get-Process -Id $TargetPid -ErrorAction Stop
      $candidates += $proc
    } catch {
      Log ("Process with id " + $TargetPid + " not found or access denied: " + $_.Exception.Message)
      exit 3
    }
  } elseif (-not [string]::IsNullOrWhiteSpace($TargetImage)) {
    $imgName = [System.IO.Path]::GetFileName($TargetImage)
    # match by ProcessName OR by reported Path containing the image name
    $all = Get-Process -ErrorAction SilentlyContinue | Where-Object {
      $match = $false
      try { $procPath = $_.Path } catch { $procPath = "" }
      if ($_.ProcessName -ieq ([System.IO.Path]::GetFileNameWithoutExtension($imgName))) {
        $match = $true
      } elseif (-not [string]::IsNullOrEmpty($procPath) -and ($procPath -like "*$imgName*")) {
        $match = $true
      }
      $match
    }
    if ($all.Count -eq 0) {
      Log ("No processes found matching image '" + $TargetImage + "'.")
      exit 4
    }
    $candidates += $all
  }

  # Heuristic safe filtering: do not terminate critical system processes
  $safeTargets = @()
  foreach ($candidate in $candidates) {
    $procId = $candidate.Id
    $name = $candidate.ProcessName
    $path = ""
    try { $path = $candidate.Path } catch {}
    $lowerName = $name.ToLowerInvariant()

    # List of disallowed process names (common critical processes)
    $disallowed = @("lsass", "wininit", "csrss", "services", "smss", "system", "winlogon", "svchost")

    if ($disallowed -contains $lowerName -or $candidate.SessionId -eq 0) {
      Log ("Skipping critical/system process: Id=" + $procId + " Name=" + $name + " Path=" + $path)
      continue
    }

    $safeTargets += $candidate
  }

  if ($safeTargets.Count -eq 0) {
    Log ("No safe targets after filtering. Exiting (code 5).")
    exit 5
  }

  $terminated = @()
  foreach ($tgt in $safeTargets) {
    $procId = $tgt.Id
    $name = $tgt.ProcessName
    Log ("Attempting to stop PID " + $procId + " (name=" + $name + ")")
    try {
      Stop-Process -Id $procId -Force -ErrorAction Stop
      Log ("Stopped process " + $procId + " (name=" + $name + ")")
      $terminated += $procId
    } catch {
      Log ("Failed to stop process " + $procId + " (name=" + $name + "): " + $_.Exception.Message)
    }
  }

  if ($terminated.Count -gt 0) {
    Log ("Successfully terminated: " + ($terminated -join ","))
    exit 0
  } else {
    Log ("No processes terminated (all failed or filtered).")
    exit 6
  }

} catch {
  DumpException $_
  exit 99
}
