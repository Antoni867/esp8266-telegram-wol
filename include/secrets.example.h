#pragma once
// Copia este archivo como include/secrets.h y rellena tus datos.
// secrets.h esta en .gitignore: nunca lo subas al repositorio.
//
// Copy this file to include/secrets.h and fill in your values.
// secrets.h is git-ignored: never commit it.

// WiFi (2.4 GHz; el ESP8266 no ve redes de 5 GHz)
#define WIFI_SSID     "MiWiFi"
#define WIFI_PASSWORD "cambia-esto"

// Token del bot (te lo da @BotFather)
#define BOT_TOKEN     "123456789:AAAA-reemplaza-con-tu-token"

// Tu chat ID de Telegram (solo este chat puede controlar el ESP).
// Si no lo sabes, dejalo en "0": escribe al bot y te respondera con tu ID.
#define ALLOWED_CHAT_ID "0"

// MAC de la tarjeta de red por cable de la PC (Wake-on-LAN)
#define PC_MAC        "AA:BB:CC:DD:EE:FF"

// Clave compartida con el agente de la PC: 64 caracteres hex.
// Generala con:  python -c "import secrets; print(secrets.token_hex(32))"
#define PC_AGENT_KEY  "0000000000000000000000000000000000000000000000000000000000000000"

// Clave para actualizar el ESP por WiFi (la usa ota.ps1)
#define OTA_PASSWORD  "cambia-esto-tambien"
