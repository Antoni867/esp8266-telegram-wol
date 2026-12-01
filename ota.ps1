# Actualiza el ESP por WiFi.
# 1) En Telegram envia /ota al bot (abre la actualizacion 5 min)
# 2) Ejecuta:  .\ota.ps1            (o .\ota.ps1 -Ip 192.168.1.X si cambio la IP)
param([string]$Ip = '192.168.1.131')
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$m = [regex]::Match((Get-Content 'include\secrets.h' -Raw), 'OTA_PASSWORD\s+"([^"]+)"')
if (-not $m.Success) { throw 'No se encontro OTA_PASSWORD en include\secrets.h' }
$env:ESP_OTA_PASS = $m.Groups[1].Value
$env:ESP_OTA_IP = $Ip
$ErrorActionPreference = 'Continue'   # pio escribe avisos en stderr
try {
  python -m platformio run -e ota -t upload 2>&1 | ForEach-Object { "$_" }
  if ($LASTEXITCODE -ne 0) { Write-Host "La subida fallo. ¿Enviaste /ota al bot hace menos de 5 min?" -ForegroundColor Red; exit 1 }
} finally {
  Remove-Item Env:ESP_OTA_PASS, Env:ESP_OTA_IP -ErrorAction SilentlyContinue
}
