<#
.SYNOPSIS
    Удаление Windows Nugget Killswitch.

.DESCRIPTION
    Запускать из PowerShell от имени администратора.

    - закрывает трей и окно, убирает автозапуск трея и ярлык в меню «Пуск»;
    - останавливает и удаляет службу, снимает все фильтры WFP утилиты
      и включает адаптеры, которые она отключала;
    - удаляет "%ProgramFiles%\NuggetKillswitch".

.PARAMETER Purge
    Удалить также конфиг, состояние и журнал ("%ProgramData%\NuggetKillswitch").
#>
param(
    [switch]$Purge
)

$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Запустите PowerShell от имени администратора.'
}

$Target = Join-Path $env:ProgramFiles 'NuggetKillswitch'
$Data = Join-Path $env:ProgramData 'NuggetKillswitch'
$svc = Join-Path $Target 'nugget-svc.exe'

Get-Process nugget-tray, nugget-gui -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-Item (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Nugget Killswitch.lnk') -ErrorAction SilentlyContinue
Remove-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'NuggetKillswitchTray' -ErrorAction SilentlyContinue
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'NuggetKillswitchTray' -ErrorAction SilentlyContinue

if (Test-Path $svc) {
    # uninstall останавливает службу, удаляет её и снимает фильтры WFP.
    & $svc uninstall
    if ($LASTEXITCODE -ne 0) {
        Write-Warning 'Служба не удалена штатно — выполняю аварийную разблокировку.'
        & $svc emergency-unblock
        sc.exe delete NuggetKillswitch | Out-Null
    }
} else {
    Write-Warning "Не найден $svc — пропускаю удаление службы."
}

Remove-Item -Recurse -Force $Target -ErrorAction SilentlyContinue

if ($Purge) {
    Remove-Item -Recurse -Force $Data -ErrorAction SilentlyContinue
    Write-Host "Данные удалены: $Data"
} else {
    Write-Host "Данные оставлены: $Data (удалите вручную или запустите с -Purge)."
}
Write-Host 'Удаление завершено.'
