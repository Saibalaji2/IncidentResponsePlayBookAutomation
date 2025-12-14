param(
  [Parameter(Mandatory=$true)]
  [string]$ProjectRoot,

  [Parameter(Mandatory=$false)]
  [string]$ApiKey = ""
)

$ErrorActionPreference = "Stop"

# Log file so you can debug task runs
$logDir = Join-Path $ProjectRoot "agent\logs"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$logFile = Join-Path $logDir "task_agent.log"

"==== RUN $(Get-Date -Format s) ====" | Out-File -FilePath $logFile -Append -Encoding utf8

try {
  if ($ApiKey -ne "") {
    $env:SOAR_API_KEY = $ApiKey
    "SOAR_API_KEY injected" | Out-File -FilePath $logFile -Append -Encoding utf8
  }

  Set-Location -LiteralPath $ProjectRoot
  "Working directory: $ProjectRoot" | Out-File -FilePath $logFile -Append -Encoding utf8

  # Prefer venv python if present (recommended)
  $venvPy = Join-Path $ProjectRoot "venv\Scripts\python.exe"
  if (Test-Path $venvPy) {
    $python = $venvPy
  } else {
    $python = (Get-Command python).Source
  }

  "Python: $python" | Out-File -FilePath $logFile -Append -Encoding utf8

  # Run the agent; append stdout/stderr to log
  & $python -m agent.agent *>> $logFile

  "Agent exited normally." | Out-File -FilePath $logFile -Append -Encoding utf8
}
catch {
  "ERROR: $($_.Exception.Message)" | Out-File -FilePath $logFile -Append -Encoding utf8
  throw
}
