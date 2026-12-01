# Agente de la PC para el ESP (Telegram -> ESP -> PC)
# Escucha UDP en la red local y solo acepta ordenes firmadas con HMAC-SHA256.
# Formato:  CMD|nonce|unixTime|hmac(CMD|nonce|unixTime)
# Respuesta: REPLY|nonce|hmac(REPLY|nonce)
# CMD: PING -> PONG, SHUTDOWN -> ACK (apaga en 30 s), CANCEL -> ACK (cancela apagado)
$ErrorActionPreference = 'Stop'
$dir  = 'C:\ProgramData\EspPcAgent'
$log  = Join-Path $dir 'agent.log'
$port = 40123
$keyBytes = [Text.Encoding]::ASCII.GetBytes((Get-Content (Join-Path $dir 'key.txt') -Raw).Trim())
$hmac = New-Object System.Security.Cryptography.HMACSHA256 (,$keyBytes)
$ascii = [Text.Encoding]::ASCII

function Write-Log($m) {
  try {
    if ((Test-Path $log) -and (Get-Item $log).Length -gt 200KB) { Move-Item $log "$log.old" -Force }
    Add-Content -Path $log -Value ("{0:yyyy-MM-dd HH:mm:ss} {1}" -f (Get-Date), $m)
  } catch {}
}
function Get-Sig([string]$s) {
  ($hmac.ComputeHash($ascii.GetBytes($s)) | ForEach-Object { $_.ToString('x2') }) -join ''
}
function Test-Equal([string]$a, [string]$b) {
  if ($a.Length -ne $b.Length) { return $false }
  $d = 0
  for ($i = 0; $i -lt $a.Length; $i++) { $d = $d -bor ([int][char]$a[$i] -bxor [int][char]$b[$i]) }
  return $d -eq 0
}

$udp = New-Object System.Net.Sockets.UdpClient $port
$seen = @{}
Write-Log "Agente iniciado en UDP $port"

while ($true) {
  $ep = New-Object System.Net.IPEndPoint ([Net.IPAddress]::Any, 0)
  try { $data = $udp.Receive([ref]$ep) } catch { Start-Sleep -Milliseconds 200; continue }
  try {
    if ($data.Length -gt 200) { continue }
    $p = $ascii.GetString($data).Trim().Split('|')
    if ($p.Count -ne 4) { continue }
    $cmd, $nonce, $ts, $sig = $p
    if ($nonce -notmatch '^[0-9a-f]{16}$' -or $ts -notmatch '^\d{1,12}$') { continue }
    if (-not (Test-Equal (Get-Sig "$cmd|$nonce|$ts") $sig.ToLower())) { Write-Log "Firma invalida desde $($ep.Address)"; continue }
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if ([Math]::Abs($now - [long]$ts) -gt 60) { Write-Log "Hora fuera de rango desde $($ep.Address)"; continue }
    if ($seen.ContainsKey($nonce)) { Write-Log "Repeticion rechazada desde $($ep.Address)"; continue }
    $seen[$nonce] = $now
    foreach ($k in @($seen.Keys)) { if ($now - $seen[$k] -gt 180) { $seen.Remove($k) } }

    $reply = $null
    switch ($cmd) {
      'PING'     { $reply = 'PONG' }
      'SHUTDOWN' { $reply = 'ACK'; Write-Log "APAGADO pedido desde $($ep.Address)" }
      'CANCEL'   { $reply = 'ACK'; Write-Log "Cancelar apagado desde $($ep.Address)" }
    }
    if (-not $reply) { continue }
    $body = "$reply|$nonce"
    $out = $ascii.GetBytes("$body|$(Get-Sig $body)")
    [void]$udp.Send($out, $out.Length, $ep)

    if ($cmd -eq 'SHUTDOWN') {
      Start-Process -FilePath "$env:SystemRoot\System32\shutdown.exe" -ArgumentList '/s /t 30 /c "Apagado remoto desde Telegram (ESP). Se apagara en 30 segundos."' -WindowStyle Hidden
    } elseif ($cmd -eq 'CANCEL') {
      Start-Process -FilePath "$env:SystemRoot\System32\shutdown.exe" -ArgumentList '/a' -WindowStyle Hidden
    }
  } catch { Write-Log "Error: $($_.Exception.Message)" }
}
