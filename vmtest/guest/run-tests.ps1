<#
.SYNOPSIS
    Проверка блокировки в тестовой ВМ Windows. НЕ запускать на рабочем ПК.

.DESCRIPTION
    Запускать от имени администратора внутри гостевой Windows 10/11, в которой:
    - два сетевых адаптера VirtualBox NAT: первый — «обычная сеть», второй
      изображает туннель Amnezia (скрипт переименует его в «AmneziaVPN»);
    - в папке -Bin лежат nugget-svc.exe, nugget-tray.exe, fake_tunnel.exe,
      а рядом с этим скриптом — папка scripts\ с install.ps1.

    Сценарии:
      T1  wfp-test: фильтры блокируют сеть, loopback работает, после теста всё снято.
      T2  взвод: заглушки служб Amnezia + маршрут через «AmneziaVPN» → armed.
      T3  обход туннеля (маршрут ушёл в обычную сеть) → triggered, сеть закрыта.
      T4  блокировка переживает перезапуск службы.
      T5  emergency-unblock снимает всё.
      T6  аварийное завершение службы туннеля (1067) → triggered.
      T7  штатная остановка туннеля → disarmed, сеть открыта; запуск → armed.

    Итог — в -Out (results.txt и журнал службы с замаскированными адресами).
    Внешний адрес в вывод не попадает.

.PARAMETER TunnelNic
    Текущее имя второго адаптера (по умолчанию «Ethernet 2»).
#>
param(
    [string]$Bin = 'C:\nkt',
    [string]$Out = 'C:\nkt\out',
    [string]$TunnelNic = 'Ethernet 2',
    [string]$MainNic = 'Ethernet',
    [string[]]$Only = @(),
    # Множитель ожиданий для медленной ВМ (например, VirtualBox поверх Hyper-V).
    [double]$TimeScale = 1
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Нужны права администратора (встроенный Administrator или отключённый UAC в тестовой ВМ).'
}

$Svc = Join-Path $env:ProgramFiles 'NuggetKillswitch\nugget-svc.exe'
$Data = Join-Path $env:ProgramData 'NuggetKillswitch'
$Journal = Join-Path $Data 'log\events.jsonl'
$TunnelSvc = 'AmneziaWGTunnel$AmneziaVPN'
$ClientSvc = 'AmneziaVPN-service'
$ProviderGuid = '8f3c2a10-6b5e-4d7a-9c21'

New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Results = Join-Path $Out 'results.txt'
Set-Content -Path $Results -Value "Nugget Killswitch VM test $(Get-Date -Format s)" -Encoding UTF8
$script:Failed = 0

function Log([string]$msg) {
    Write-Host $msg
    Add-Content -Path $Results -Value $msg -Encoding UTF8
}

function Check([string]$name, [bool]$ok, [string]$detail = '') {
    $tag = if ($ok) { 'PASS' } else { $script:Failed++; 'FAIL' }
    Log ("  [{0}] {1}{2}" -f $tag, $name, $(if ($detail) { " — $detail" } else { '' }))
}

function Want([string]$t) { $Only.Count -eq 0 -or $Only -contains $t }

# Сеть наружу: TCP 443 к двум адресам (без DNS) и HTTPS с DNS.
function Test-Internet {
    foreach ($ip in '1.1.1.1', '8.8.8.8') {
        $c = New-Object Net.Sockets.TcpClient
        try {
            $ar = $c.BeginConnect($ip, 443, $null, $null)
            if ($ar.AsyncWaitHandle.WaitOne(3000) -and $c.Connected) { return $true }
        } catch {} finally { $c.Close() }
    }
    try {
        Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 'https://www.msftconnecttest.com/connecttest.txt' | Out-Null
        return $true
    } catch { return $false }
}

function Test-Loopback {
    $l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
    $l.Start()
    try {
        $c = New-Object Net.Sockets.TcpClient
        $ar = $c.BeginConnect('127.0.0.1', $l.LocalEndpoint.Port, $null, $null)
        $ok = $ar.AsyncWaitHandle.WaitOne(2000) -and $c.Connected
        $c.Close(); return $ok
    } catch { return $false } finally { $l.Stop() }
}

# Сколько фильтров WFP с ключами утилиты сейчас в системе.
function Get-OurFilterCount {
    $xml = Join-Path $env:TEMP 'nkt-filters.xml'
    netsh wfp show filters file="$xml" | Out-Null
    $n = (Select-String -Path $xml -Pattern "<filterKey>\{$ProviderGuid-0" -AllMatches).Count
    Remove-Item $xml -ErrorAction SilentlyContinue
    return $n
}

function Journal-Lines {
    if (Test-Path $Journal) { Get-Content $Journal -Encoding UTF8 } else { @() }
}

# Ждать в журнале строку, подходящую под шаблон, появившуюся после отметки $since (номер строки).
function Wait-Journal([string]$pattern, [int]$since, [int]$timeoutSec = 30) {
    $deadline = (Get-Date).AddSeconds($timeoutSec * $TimeScale)
    do {
        $lines = @(Journal-Lines)
        if ($lines.Count -gt $since) {
            $hit = $lines[$since..($lines.Count - 1)] | Where-Object { $_ -match $pattern } | Select-Object -First 1
            if ($hit) { return $hit }
        }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    return $null
}

function Mark { @(Journal-Lines).Count }

function Wait-ServiceState([string]$name, [string]$state, [int]$sec = 20) {
    (Get-Service -Name $name).WaitForStatus($state, (New-TimeSpan -Seconds ($sec * $TimeScale)))
}

function Set-TunnelPreferred([bool]$preferred) {
    $tm = if ($preferred) { 5 } else { 500 }
    Set-NetIPInterface -InterfaceAlias 'AmneziaVPN' -AddressFamily IPv4 -InterfaceMetric $tm
    Set-NetIPInterface -InterfaceAlias $MainNic -AddressFamily IPv4 -InterfaceMetric 50
}

# Полный сброс: снять блокировку, удалить состояние, запустить службу заново.
function Reset-Nugget {
    & $Svc emergency-unblock | Out-Null
    Remove-Item (Join-Path $Data 'state.json') -ErrorAction SilentlyContinue
    Set-TunnelPreferred $true
    foreach ($s in $TunnelSvc, $ClientSvc) {
        if ((Get-Service $s).Status -ne 'Running') { Start-Service $s }
    }
    Start-Sleep -Seconds 2
}

function Start-Armed([string]$label) {
    $m = Mark
    Start-Service NuggetKillswitch
    $hit = Wait-Journal '"to":"armed"' $m 45
    Check "${label}: служба взвелась (armed)" ([bool]$hit)
    return [bool]$hit
}

Log "Bin=$Bin  Out=$Out"

# ---------------------------------------------------------------- T1
if (Want 'T1') {
    Log 'T1 wfp-test'
    $exe = Join-Path $Bin 'nugget-svc.exe'
    Check 'сеть до теста' (Test-Internet)
    $dur = [string][int](20 * $TimeScale)
    $p = Start-Process -FilePath $exe -ArgumentList @('wfp-test', $dur) -PassThru `
        -RedirectStandardOutput (Join-Path $Out 't1-stdout.txt') -RedirectStandardError (Join-Path $Out 't1-stderr.txt')
    $null = $p.Handle  # без открытого описателя ExitCode после выхода пустой
    Start-Sleep -Seconds ([int](5 * $TimeScale))
    $n = Get-OurFilterCount
    Check 'фильтры установлены' ($n -gt 0) "фильтров: $n"
    Check 'сеть закрыта' (-not (Test-Internet))
    Check 'loopback работает' (Test-Loopback)
    $p.WaitForExit([int](40000 * $TimeScale)) | Out-Null
    Check 'wfp-test завершился с кодом 0' ($p.ExitCode -eq 0) "код $($p.ExitCode)"
    Start-Sleep -Seconds 2
    Check 'фильтры сняты' ((Get-OurFilterCount) -eq 0)
    Check 'сеть после теста' (Test-Internet)
}

# ---------------------------------------------------------------- подготовка T2–T7
$needSvc = @('T2', 'T3', 'T4', 'T5', 'T6', 'T7') | Where-Object { Want $_ }
if ($needSvc) {
    Log 'Подготовка: адаптер-туннель, заглушки служб Amnezia, установка службы'
    if (-not (Get-NetAdapter -Name 'AmneziaVPN' -ErrorAction SilentlyContinue)) {
        Rename-NetAdapter -Name $TunnelNic -NewName 'AmneziaVPN'
    }
    Set-TunnelPreferred $true

    $fake = Join-Path $Bin 'fake_tunnel.exe'
    foreach ($s in $TunnelSvc, $ClientSvc) {
        if (-not (Get-Service $s -ErrorAction SilentlyContinue)) {
            New-Service -Name $s -BinaryPathName "`"$fake`"" -StartupType Manual | Out-Null
        }
        if ((Get-Service $s).Status -ne 'Running') { Start-Service $s }
    }

    if (-not (Test-Path $Svc)) {
        & (Join-Path $PSScriptRoot 'scripts\install.ps1') -Source $Bin
        Get-Process nugget-tray -ErrorAction SilentlyContinue | Stop-Process -Force
    }
    Stop-Service NuggetKillswitch -Force
    Wait-ServiceState NuggetKillswitch 'Stopped'

    # Внешний адрес через «туннель» — в разрешённые. В вывод не печатается.
    $ip = (Invoke-RestMethod -UseBasicParsing -TimeoutSec 10 'https://api4.ipify.org').Trim()
    $cfg = [ordered]@{
        schema       = 1
        observe_only = $false
        strict_mode  = $false
        ipv4         = [ordered]@{ mode = 'monitor'; entries = @("$ip/32") }
        ipv6         = [ordered]@{ mode = 'ignore' }
    }
    $json = $cfg | ConvertTo-Json -Depth 5
    [IO.File]::WriteAllText((Join-Path $Data 'config.json'), $json, (New-Object Text.UTF8Encoding($false)))
    Remove-Item (Join-Path $Data 'state.json') -ErrorAction SilentlyContinue
    Log '  конфиг записан (режим защиты, адрес «туннеля» разрешён)'
}

# ---------------------------------------------------------------- T2/T3/T4/T5
if ((Want 'T2') -or (Want 'T3') -or (Want 'T4') -or (Want 'T5')) {
    Log 'T2 взвод по туннелю'
    if (Start-Armed 'T2') {
        Check 'T2: сеть открыта при взведённой защите' (Test-Internet)

        if ((Want 'T3') -or (Want 'T4') -or (Want 'T5')) {
            Log 'T3 обход туннеля: маршрут уходит в обычную сеть'
            $m = Mark
            Set-TunnelPreferred $false
            $hit = Wait-Journal '"event":"triggered".*"kind":"route_bypass"' $m 20
            Check 'T3: срабатывание route_bypass' ([bool]$hit)
            Check 'T3: не симуляция' ($hit -and $hit -match '"simulated":false')
            $br = Wait-Journal '"event":"block_result"' $m 15
            Check 'T3: блокировка полная' ($br -and $br -match '"complete":true') "$br"
            $n = Get-OurFilterCount
            Check 'T3: фильтры установлены' ($n -gt 0) "фильтров: $n"
            Check 'T3: сеть закрыта' (-not (Test-Internet))
            Check 'T3: loopback работает' (Test-Loopback)
            Set-TunnelPreferred $true
            Start-Sleep -Seconds 3
            Check 'T3: возврат маршрута не снимает блокировку' (-not (Test-Internet))

            if ((Want 'T4') -or (Want 'T5')) {
                Log 'T4 перезапуск службы при блокировке'
                Stop-Service NuggetKillswitch -Force
                Wait-ServiceState NuggetKillswitch 'Stopped'
                Check 'T4: служба остановлена — сеть всё ещё закрыта' (-not (Test-Internet))
                $m = Mark
                Start-Service NuggetKillswitch
                $hit = Wait-Journal '"event":"service_started"' $m 20
                Check 'T4: после запуска фаза triggered' ($hit -and $hit -match 'triggered') "$hit"
                Check 'T4: сеть закрыта' (-not (Test-Internet))
            }
            if (Want 'T5') {
                Log 'T5 emergency-unblock'
                & $Svc emergency-unblock | Out-Null
                Check 'T5: код 0' ($LASTEXITCODE -eq 0) "код $LASTEXITCODE"
                Check 'T5: фильтры сняты' ((Get-OurFilterCount) -eq 0)
                Check 'T5: сеть открыта' (Test-Internet)
                $st = Get-Content (Join-Path $Data 'state.json') -Raw -ErrorAction SilentlyContinue
                Check 'T5: записана пауза' ($st -and $st -match '"pause"\s*:\s*\{')
            }
        }
    }
}

# ---------------------------------------------------------------- T6
if (Want 'T6') {
    Log 'T6 аварийное завершение туннеля'
    Reset-Nugget
    if (Start-Armed 'T6') {
        $m = Mark
        $svcPid = (Get-CimInstance Win32_Service -Filter "Name='$TunnelSvc'").ProcessId
        Stop-Process -Id $svcPid -Force
        $hit = Wait-Journal '"kind":"tunnel_crashed"' $m 20
        Check 'T6: срабатывание tunnel_crashed' ([bool]$hit)
        Start-Sleep -Seconds 2
        Check 'T6: сеть закрыта' (-not (Test-Internet))
    }
}

# ---------------------------------------------------------------- T7
if (Want 'T7') {
    Log 'T7 штатная остановка туннеля'
    Reset-Nugget
    if (Start-Armed 'T7') {
        $m = Mark
        Stop-Service $TunnelSvc
        $g = Wait-Journal '"event":"tunnel_stopped"' $m 15
        Check 'T7: остановка признана штатной' ($g -and $g -match '"graceful":true') "$g"
        $d = Wait-Journal '"to":"disarmed"' $m 15
        Check 'T7: защита снята (disarmed)' ([bool]$d)
        Start-Sleep -Seconds 3
        Check 'T7: срабатывания нет' (-not (Wait-Journal '"event":"triggered"' $m 1))
        Check 'T7: сеть открыта' (Test-Internet)
        $m = Mark
        Start-Service $TunnelSvc
        Check 'T7: повторный взвод' ([bool](Wait-Journal '"to":"armed"' $m 45))
    }
}

# ---------------------------------------------------------------- итог
if ($needSvc) {
    & $Svc emergency-unblock | Out-Null
    Remove-Item (Join-Path $Data 'state.json') -ErrorAction SilentlyContinue
}
# Журнал — с замаскированными адресами.
$masked = Journal-Lines | ForEach-Object {
    $_ -replace '\b(\d{1,3})\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', '$1.x.x.x' `
       -replace '\b([0-9a-fA-F]{1,4}):[0-9a-fA-F:]{2,}\b', '$1:x:x'
}
Set-Content -Path (Join-Path $Out 'events-masked.jsonl') -Value $masked -Encoding UTF8
Log ''
Log $(if ($script:Failed -eq 0) { 'ИТОГ: все проверки пройдены' } else { "ИТОГ: провалено проверок: $script:Failed" })
Log 'Служба оставлена на паузе, блокировка снята.'
exit $script:Failed
