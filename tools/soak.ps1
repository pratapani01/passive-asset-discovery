# Sustained-run check: starts the tool in live mode and every 30 seconds writes
# memory use, packet counters and device count to soak.csv.
# Run from the repository root in an Administrator PowerShell:
#   .\tools\soak.ps1 -Interface Wi-Fi -Minutes 60
param(
  [string]$Interface = "Wi-Fi",
  [int]$Minutes = 60,
  [string]$Addr = "127.0.0.1:8085"
)
go build -o soak-scan.exe ./cmd
if ($LASTEXITCODE -ne 0) { exit 1 }
$p = Start-Process -FilePath .\soak-scan.exe -ArgumentList "-addr",$Addr,"live",$Interface -PassThru -WindowStyle Hidden
"time,working_set_mb,packets,skipped,dropped,state,devices" | Out-File soak.csv -Encoding ascii
$end = (Get-Date).AddMinutes($Minutes)
try {
  while ((Get-Date) -lt $end -and -not $p.HasExited) {
    Start-Sleep -Seconds 30
    try {
      $s = Invoke-RestMethod "http://$Addr/status.json"
      $n = Invoke-RestMethod "http://$Addr/network.json"
      $p.Refresh()
      $mb = [math]::Round($p.WorkingSet64 / 1MB, 1)
      "{0},{1},{2},{3},{4},{5},{6}" -f (Get-Date -Format s),$mb,$s.packets,$s.skipped,$s.dropped,$s.state,$n.device_count | Tee-Object soak.csv -Append
    } catch { "poll failed: $_" }
  }
} finally {
  if (-not $p.HasExited) { Stop-Process -Id $p.Id }
  Remove-Item soak-scan.exe -ErrorAction SilentlyContinue
}
"Done. Send soak.csv. Memory should level off, not grow without end."
