<#
.SYNOPSIS
    Собирает папку для копирования в тестовую ВМ: vmtest\stage\ (exe, сценарий, install.ps1).
#>
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$stage = Join-Path $root 'vmtest\stage'

Push-Location $root
try {
    cargo build --release -p nugget-svc -p nugget-tray
    if ($LASTEXITCODE -ne 0) { throw 'cargo build завершился с ошибкой' }
    cargo build --release -p nugget-svc --example fake_tunnel
    if ($LASTEXITCODE -ne 0) { throw 'сборка fake_tunnel завершилась с ошибкой' }
} finally { Pop-Location }

Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path (Join-Path $stage 'scripts') | Out-Null
Copy-Item (Join-Path $root 'target\release\nugget-svc.exe') $stage
Copy-Item (Join-Path $root 'target\release\nugget-tray.exe') $stage
Copy-Item (Join-Path $root 'target\release\examples\fake_tunnel.exe') $stage
Copy-Item (Join-Path $root 'vmtest\guest\run-tests.ps1') $stage
Copy-Item (Join-Path $root 'vmtest\guest\probe-wfp.ps1') $stage
Copy-Item (Join-Path $root 'scripts\install.ps1') (Join-Path $stage 'scripts')
Write-Host "Готово: $stage — скопируйте содержимое в C:\nkt гостя."
