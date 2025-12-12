# agent/playbooks/dump_process_memory.ps1
Param(
    [string]$pid = "",
    [string]$image = "",
    [string]$outdir = ""
)

if (-not $outdir) {
    $outdir = "$env:TEMP\soar_dumps"
}
New-Item -Path $outdir -ItemType Directory -Force | Out-Null

# ProcDump: must place procdump.exe in the same folder as this script or on PATH
$procdump = "procdump.exe"
if (-not (Get-Command $procdump -ErrorAction SilentlyContinue)) {
    Write-Output "procdump not found on PATH. Please install Sysinternals ProcDump and add to PATH."
    exit 2
}

if ($pid) {
    $target = $pid
} elseif ($image) {
    # try to find PID by image name
    $proc = Get-Process -Name ([IO.Path]::GetFileNameWithoutExtension($image)) -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($proc) {
        $target = $proc.Id
    } else {
        Write-Output "No process found matching image $image"
        exit 3
    }
} else {
    Write-Output "Missing pid or image"
    exit 4
}

$timestamp = (Get-Date).ToString("yyyyMMdd_HHmmss")
$outfile = Join-Path $outdir ("proc_{0}_{1}.dmp" -f $target, $timestamp)

# full memory dump
& $procdump -ma $target $outfile
$rc = $LASTEXITCODE
Write-Output "procdump exitcode: $rc, output file: $outfile"
exit $rc
