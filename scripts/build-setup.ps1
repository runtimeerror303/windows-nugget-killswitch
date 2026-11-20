<#
.SYNOPSIS
    Сборка установщика Windows Nugget Killswitch.

.DESCRIPTION
    1. Собирает службу, трей и окно (release).
    2. Собирает nugget-setup.exe, встраивая в него эти три файла.
    3. Кладёт результат в dist\NuggetKillswitch-Setup-<версия>.exe.

    Права администратора для сборки не нужны.
#>
$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot '..')
Push-Location $root
try {
    cargo build --release -p nugget-svc -p nugget-tray -p nugget-gui
    if ($LASTEXITCODE -ne 0) { throw "Сборка программы завершилась с кодом $LASTEXITCODE" }

    $env:NUGGET_PAYLOAD_DIR = Join-Path $root 'target\release'
    cargo build --release -p nugget-setup
    if ($LASTEXITCODE -ne 0) { throw "Сборка установщика завершилась с кодом $LASTEXITCODE" }

    $version = (cargo metadata --format-version 1 --no-deps | ConvertFrom-Json).packages |
        Where-Object name -eq 'nugget-setup' | Select-Object -ExpandProperty version
    New-Item -ItemType Directory -Force -Path (Join-Path $root 'dist') | Out-Null
    $out = Join-Path $root "dist\NuggetKillswitch-Setup-$version.exe"
    Copy-Item (Join-Path $root 'target\release\nugget-setup.exe') $out -Force
    $mb = [math]::Round((Get-Item $out).Length / 1MB, 1)
    Write-Host "Готово: $out ($mb МБ)"
} finally {
    Remove-Item Env:\NUGGET_PAYLOAD_DIR -ErrorAction SilentlyContinue
    Pop-Location
}
