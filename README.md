# ESP8266 Telegram PC Controller

Remote power control for a Windows PC through a Telegram bot running on an ESP8266, with a security-first design: verified TLS, HMAC-signed commands with replay protection, and password-protected, time-limited OTA updates. It also monitors and logs internet and power outages.

> 🇪🇸 Resumen en español más abajo.

<!-- Add 2–3 screenshots of the Telegram chat and a short GIF/video of the device here -->
<!-- ![Telegram bot](docs/telegram.png) -->

## Features

- **Wake-on-LAN**: turn the PC on from anywhere with one tap in Telegram, then watch the boot and confirm when it comes online.
- **Remote shutdown**: signed command to a small agent on the PC, with a confirmation step and a 30 s cancel window.
- **Outage tracker**: detects and classifies outages (Wi-Fi/router, ISP, or power loss on the ESP itself), stores them in LittleFS, and reports 7- and 30-day stats with latency to the router, Cloudflare and Google.
- **Secure OTA**: closed by default. `/ota` opens a 5-minute, password-protected window, reachable only from the local network.
- **Telegram keyboard UI** with quick-action buttons.

## Security design

| Threat | Mitigation |
|---|---|
| Strangers messaging the bot | Only one whitelisted chat ID (private chat, sender must match) is obeyed. Unknown users get no reply, and the owner is alerted (rate-limited). |
| MITM on the Telegram connection | TLS verified against Telegram's root CA (BearSSL `X509List`), not `setInsecure()`. |
| Forged LAN commands to the PC | `CMD\|nonce\|unixTime\|HMAC-SHA256`, verified on the PC with a constant-time comparison. |
| Replay attacks | Random 64-bit nonce + ±60 s timestamp window + seen-nonce cache. Replies are signed too. |
| Stale or queued commands | Telegram messages older than 2 minutes are ignored (e.g. after a power cut). |
| Abuse | Wake cooldown (30 s) and shutdown confirmation. |
| Firmware tampering | OTA disabled unless explicitly opened from Telegram, with password, for 5 min. |
| PC agent exposure | UDP port allowed only from the local subnet, on the Ethernet interface only. Agent folder and key readable only by SYSTEM/Administrators. Runs as a scheduled task with auto-restart. |

## Architecture

```
Telegram  ──TLS──►  ESP8266 (NodeMCU)  ──WoL magic packet──►  PC (power on)
                         │
                         └──UDP, HMAC-signed──►  pc-agent (PowerShell, SYSTEM)  ──►  shutdown /s | /a
```

## Hardware

- NodeMCU v2 (ESP8266), USB power
- A PC with Wake-on-LAN enabled in BIOS/UEFI and on the Ethernet adapter

## Setup

1. Copy `include/secrets.example.h` to `include/secrets.h` and fill in your Wi-Fi, bot token (from @BotFather), PC MAC address and keys.
2. Flash over USB with PlatformIO:
   ```
   pio run -e esp8266 -t upload
   ```
3. Install the PC agent (run as Administrator). It reads the key from `secrets.h`:
   ```
   powershell -ExecutionPolicy Bypass -File pc-agent\run-install.ps1
   ```
4. Message your bot. If `ALLOWED_CHAT_ID` is `"0"`, it replies with your chat ID: put it in `secrets.h` and reflash.

**Later updates over Wi-Fi:** send `/ota` to the bot, then run `.\ota.ps1` (or `.\ota.ps1 -Ip 192.168.1.X`).

## Bot commands

| Command / button | Action |
|---|---|
| `/encender` · *Encender PC* | Send Wake-on-LAN and watch the boot |
| `/apagar` · *Apagar PC* | Ask for confirmation, then shut down in 30 s |
| `/cancelar` | Cancel a pending shutdown |
| `/estado` · *Estado* | PC online/offline, Wi-Fi signal, uptime, firmware version |
| `/internet` · *Internet* | Latency + outage history (7/30 days) |
| `/borrarcortes` | Clear the outage log |
| `/ota` | Open the OTA window for 5 minutes |

## Tech stack

C++ (Arduino framework) · PlatformIO · ESP8266 · BearSSL · LittleFS · UniversalTelegramBot · ArduinoJson · PowerShell · Windows Task Scheduler / Firewall

---

## 🇪🇸 Resumen

Bot de Telegram en un ESP8266 que **enciende la PC a distancia** (Wake-on-LAN) y la **apaga** mediante un agente en Windows. Las órdenes van firmadas con HMAC-SHA256 y tienen protección contra repetición. Además **registra los cortes de internet y de luz** con estadísticas. La conexión con Telegram usa TLS verificado, solo obedece al dueño y la actualización por WiFi (OTA) está cerrada salvo que se abra con `/ota`, con clave y durante 5 minutos.

Instalación: copia `include/secrets.example.h` como `include/secrets.h`, rellena tus datos, sube el firmware con PlatformIO e instala el agente con `pc-agent\run-install.ps1` como administrador.

## License

MIT
