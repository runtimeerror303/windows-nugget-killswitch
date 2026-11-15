# Диагностика: когда появляются и исчезают фильтры wfp-test (медленная ВМ).
param([int]$Secs = 30)
$out = 'C:\nkt\out'
New-Item -ItemType Directory -Force $out | Out-Null
$log = Join-Path $out 'probe.txt'
Set-Content $log '' -Encoding UTF8
function Count {
    $x = Join-Path $env:TEMP 'pf.xml'
    netsh wfp show filters file="$x" | Out-Null
    (Select-String -Path $x -Pattern '8f3c2a10-6b5e-4d7a-9c21-0' -AllMatches).Matches.Count
}
function Net {
    $c = New-Object Net.Sockets.TcpClient
    try { $ar = $c.BeginConnect('1.1.1.1', 443, $null, $null); $ar.AsyncWaitHandle.WaitOne(2000) -and $c.Connected } catch { $false } finally { $c.Close() }
}
$t0 = Get-Date
$psi = New-Object Diagnostics.ProcessStartInfo 'C:\nkt\nugget-svc.exe', "wfp-test $Secs"
$psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
$p = [Diagnostics.Process]::Start($psi)
$so = $p.StandardOutput.ReadToEndAsync(); $se = $p.StandardError.ReadToEndAsync()
while (-not $p.HasExited -and ((Get-Date) - $t0).TotalSeconds -lt ($Secs * 4 + 60)) {
    $line = '{0,6:N1}s filters={1} net={2}' -f ((Get-Date) - $t0).TotalSeconds, (Count), (Net)
    Add-Content $log $line -Encoding UTF8
}
$p.WaitForExit(5000) | Out-Null
Add-Content $log ('exit={0} after {1:N1}s' -f $p.ExitCode, ((Get-Date) - $t0).TotalSeconds) -Encoding UTF8
Add-Content $log ('after: filters={0} net={1}' -f (Count), (Net)) -Encoding UTF8
Add-Content $log "stdout: $($so.Result)" -Encoding UTF8
Add-Content $log "stderr: $($se.Result)" -Encoding UTF8
