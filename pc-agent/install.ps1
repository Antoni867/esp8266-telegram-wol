# Instala el agente (ejecutar como administrador):
#   powershell -ExecutionPolicy Bypass -File install.ps1 -Key <clave hex>
param([Parameter(Mandatory)][string]$Key)
$ErrorActionPreference = 'Stop'
$dir = 'C:\ProgramData\EspPcAgent'
New-Item -ItemType Directory -Force $dir | Out-Null

# Solo SYSTEM y Administradores pueden leer/modificar la carpeta (clave y script)
icacls $dir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null

Copy-Item (Join-Path $PSScriptRoot 'agent.ps1') (Join-Path $dir 'agent.ps1') -Force
Set-Content -Path (Join-Path $dir 'key.txt') -Value $Key -Encoding ascii -NoNewline

# Firewall: UDP 40123 solo desde la red local, solo por la tarjeta Ethernet (no VPNs)
Get-NetFirewallRule -DisplayName 'ESP PC Agent' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'ESP PC Agent' -Direction Inbound -Action Allow -Protocol UDP `
  -LocalPort 40123 -RemoteAddress LocalSubnet -InterfaceAlias 'Ethernet' -Profile Any | Out-Null

# Tarea programada: arranca con Windows como SYSTEM y se reinicia si falla
$action    = New-ScheduledTaskAction -Execute 'powershell.exe' `
  -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$dir\agent.ps1`""
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
  -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName 'ESP PC Agent' -Action $action -Trigger $trigger -Principal $principal `
  -Settings $settings -Force | Out-Null
Stop-ScheduledTask -TaskName 'ESP PC Agent' -ErrorAction SilentlyContinue
Start-ScheduledTask -TaskName 'ESP PC Agent'
"OK"
