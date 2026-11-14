<#
.SYNOPSIS
    Установка или обновление Windows Nugget Killswitch.

.DESCRIPTION
    Запускать из PowerShell от имени администратора в корне репозитория после
    `cargo build --workspace --release`.

    - копирует nugget-svc.exe и nugget-tray.exe в "%ProgramFiles%\NuggetKillswitch";
    - устанавливает и запускает службу (при обновлении — останавливает и запускает снова);
    - включает автозапуск трея для всех пользователей (HKLM\...\Run);
    - запускает трей в текущем сеансе без повышенных прав.

    Служба стартует в режиме наблюдения: блокировка не выполняется, пока вы не
    переключите режим на «Защита» в меню трея.

.PARAMETER Source
    Папка с собранными exe (по умолчанию target\release).
#>
param(
    [string]$Source = (Join-Path $PSScriptRoot '..\target\release')
)

$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Запустите PowerShell от имени администратора.'
}

$Source = (Resolve-Path $Source).Path
foreach ($f in 'nugget-svc.exe', 'nugget-tray.exe') {
    if (-not (Test-Path (Join-Path $Source $f))) {
        throw "Не найден $f в $Source. Сначала: cargo build --workspace --release"
    }
}

$Target = Join-Path $env:ProgramFiles 'NuggetKillswitch'
$ServiceName = 'NuggetKillswitch'
$RunKey = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'

# Трей держит exe открытым — закрываем его на время копирования.
Get-Process nugget-tray -ErrorAction SilentlyContinue | Stop-Process -Force

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host 'Служба уже установлена — обновление.'
    if ($existing.Status -ne 'Stopped') {
        Stop-Service -Name $ServiceName -Force
        $existing.WaitForStatus('Stopped', (New-TimeSpan -Seconds 20))
    }
}

New-Item -ItemType Directory -Force -Path $Target | Out-Null
Copy-Item (Join-Path $Source 'nugget-svc.exe') $Target -Force
Copy-Item (Join-Path $Source 'nugget-tray.exe') $Target -Force

$svc = Join-Path $Target 'nugget-svc.exe'
$tray = Join-Path $Target 'nugget-tray.exe'

if ($existing) {
    Start-Service -Name $ServiceName
} else {
    & $svc install
    if ($LASTEXITCODE -ne 0) { throw "Установка службы завершилась с кодом $LASTEXITCODE" }
}

Set-ItemProperty -Path $RunKey -Name 'NuggetKillswitchTray' -Value "`"$tray`""

# Запуск трея без повышенных прав: через Проводник, а не из этого (повышенного) процесса.
Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$tray`""

Write-Host ''
Write-Host "Готово. Программа: $Target"
Write-Host "Данные и журнал: $env:ProgramData\NuggetKillswitch"
Write-Host 'Служба работает в режиме наблюдения. Порядок первого запуска — в INSTALL.md.'
