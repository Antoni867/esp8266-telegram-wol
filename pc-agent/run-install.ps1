# Lanzador: lee la clave de include\secrets.h e instala el agente (ejecutar como admin)
$log = Join-Path $env:TEMP 'espagent_install.txt'
Start-Transcript -Path $log -Force | Out-Null
try {
  $secrets = Join-Path (Split-Path $PSScriptRoot -Parent) 'include\secrets.h'
  $k = ([regex]::Match((Get-Content $secrets -Raw), 'PC_AGENT_KEY\s+"([0-9a-f]{64})"')).Groups[1].Value
  if (-not $k) { throw "No se encontro PC_AGENT_KEY en secrets.h" }
  & (Join-Path $PSScriptRoot 'install.ps1') -Key $k
} catch { "ERROR: $($_.Exception.Message)"; Stop-Transcript | Out-Null; exit 1 }
Stop-Transcript | Out-Null
