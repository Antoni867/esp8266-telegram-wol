#include <Arduino.h>
#include <ESP8266WiFi.h>
#include <WiFiClientSecure.h>
#include <WiFiUdp.h>
#include <UniversalTelegramBot.h>
#include <WakeOnLan.h>
#include <bearssl/bearssl.h>
#include <ArduinoOTA.h>
#include <LittleFS.h>
#include <vector>
#include <time.h>
#include "secrets.h"

// ---- Seguridad ----
// - Solo responde a ALLOWED_CHAT_ID en chat privado (el remitente debe ser ese mismo usuario).
// - A desconocidos no les responde nada; te avisa a ti del intento.
// - Ignora mensajes viejos (p.ej. acumulados mientras el ESP estaba apagado).
// - Limita los paquetes de encendido (cooldown) y pide confirmacion para apagar.
// - TLS verificado contra la CA raiz de Telegram. Sin puertos abiertos hacia internet.
// - Ordenes a la PC (UDP en la red local) firmadas con HMAC-SHA256 + nonce + hora.
const unsigned long WAKE_COOLDOWN_MS = 30000;   // 30 s entre encendidos
const long MAX_MSG_AGE_S = 120;                 // ignora mensajes de hace mas de 2 min
const unsigned long ALERT_COOLDOWN_MS = 60000;  // max 1 alerta de intruso por minuto
const unsigned long CONFIRM_WINDOW_MS = 30000;  // tiempo para confirmar apagado
const unsigned long BOOT_WATCH_MS = 180000;     // vigila el encendido 3 min
const unsigned long BOOT_CHECK_EVERY_MS = 10000;
const uint16_t AGENT_PORT = 40123;              // puerto del agente en la PC
const uint16_t LOCAL_AGENT_PORT = 40124;
// OTA: cerrado por defecto. /ota lo abre 5 min, con clave, solo en la red local.
const unsigned long OTA_WINDOW_MS = 300000;
const char *FW_VERSION = __DATE__ " " __TIME__;
bool otaActive = false;
unsigned long otaStart = 0;

X509List cert(TELEGRAM_CERTIFICATE_ROOT);
WiFiClientSecure secured;
UniversalTelegramBot bot(BOT_TOKEN, secured);
WiFiUDP udp;
WakeOnLan WOL(udp);
WiFiUDP agentUdp;

const unsigned long POLL_MS = 1000;
unsigned long lastPoll = 0;
unsigned long lastWake = 0;
unsigned long lastAlert = 0;
unsigned long confirmUntil = 0;
unsigned long bootWatchStart = 0;
unsigned long lastBootCheck = 0;
bool everWoke = false;
bool everAlerted = false;
bool confirmPending = false;
bool bootWatching = false;
const int LED = LED_BUILTIN;  // activo en LOW

const char *KEYBOARD = "[[\"Encender PC\",\"Apagar PC\"],[\"Estado\",\"Internet\"]]";
const char *CONFIRM_KEYBOARD = "[[\"✅ Sí, apagar\"],[\"Cancelar\"]]";
const char *CANCEL_KEYBOARD = "[[\"Cancelar apagado\"],[\"Estado\"]]";

void blink(int n) {
  for (int i = 0; i < n; i++) {
    digitalWrite(LED, LOW);  delay(80);
    digitalWrite(LED, HIGH); delay(80);
  }
}

void connectWiFi() {
  if (WiFi.status() == WL_CONNECTED) return;
  Serial.printf("Conectando a %s", WIFI_SSID);
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  unsigned long t0 = millis();
  while (WiFi.status() != WL_CONNECTED) {
    delay(300);
    Serial.print('.');
    if (millis() - t0 > 30000) {
      Serial.println("\nNo conecta, reiniciando...");
      ESP.restart();
    }
  }
  Serial.printf("\nWiFi OK, IP: %s\n", WiFi.localIP().toString().c_str());
}

// ---------- Agente de la PC ----------
String hmacHex(const String &s) {
  br_hmac_key_context kc;
  br_hmac_context hc;
  uint8_t out[32];
  br_hmac_key_init(&kc, &br_sha256_vtable, PC_AGENT_KEY, strlen(PC_AGENT_KEY));
  br_hmac_init(&hc, &kc, 0);
  br_hmac_update(&hc, s.c_str(), s.length());
  br_hmac_out(&hc, out);
  char hex[65];
  for (int i = 0; i < 32; i++) sprintf(hex + i * 2, "%02x", out[i]);
  hex[64] = 0;
  return String(hex);
}

IPAddress broadcastAddr() {
  IPAddress ip = WiFi.localIP(), m = WiFi.subnetMask();
  return IPAddress(ip[0] | (~m[0] & 0xFF), ip[1] | (~m[1] & 0xFF),
                   ip[2] | (~m[2] & 0xFF), ip[3] | (~m[3] & 0xFF));
}

// Envia CMD firmado y espera la respuesta firmada esperada.
bool agentRequest(const char *cmd, const char *expect, unsigned long timeoutMs) {
  while (agentUdp.parsePacket() > 0) agentUdp.flush();
  char nonce[17];
  snprintf(nonce, sizeof(nonce), "%08x%08x", ESP.random(), ESP.random());
  String body = String(cmd) + "|" + nonce + "|" + String((long)time(nullptr));
  String pkt = body + "|" + hmacHex(body);
  agentUdp.beginPacket(broadcastAddr(), AGENT_PORT);
  agentUdp.write((const uint8_t *)pkt.c_str(), pkt.length());
  agentUdp.endPacket();

  String expBody = String(expect) + "|" + nonce;
  String expected = expBody + "|" + hmacHex(expBody);
  unsigned long t0 = millis();
  while (millis() - t0 < timeoutMs) {
    int n = agentUdp.parsePacket();
    if (n > 0) {
      char buf[160];
      int len = agentUdp.read(buf, sizeof(buf) - 1);
      if (len > 0) {
        buf[len] = 0;
        String r(buf);
        r.trim();
        if (r == expected) return true;
      }
    }
    delay(10);
  }
  return false;
}

bool pcOnline() {
  return agentRequest("PING", "PONG", 900) || agentRequest("PING", "PONG", 900);
}

// ---------- Telegram ----------
void sendWake() {
  WOL.setRepeat(3, 100);
  WOL.calculateBroadcastAddress(WiFi.localIP(), WiFi.subnetMask());
  WOL.sendMagicPacket(PC_MAC);
  blink(3);
}

void alertOwner(const String &chatId, const String &fromName, const String &text) {
  if (everAlerted && millis() - lastAlert < ALERT_COOLDOWN_MS) return;
  everAlerted = true;
  lastAlert = millis();
  String t = text.substring(0, 60);
  bot.sendMessage(ALLOWED_CHAT_ID,
    "⚠️ Intento no autorizado\nChat: " + chatId + "\nNombre: " + fromName + "\nTexto: " + t);
}

void reply(const String &msg, const char *kb = KEYBOARD) {
  bot.sendMessageWithReplyKeyboard(ALLOWED_CHAT_ID, msg, "", kb, true);
}

// ---------- Monitor de internet ----------
// Cada 30 s prueba conectar a 1.1.1.1:53 y 8.8.8.8:53. 2 fallos seguidos = caido.
// Distingue: 'I' internet (Entel) caido, 'W' WiFi/router caido, 'L' ESP sin energia (corte de luz).
// Guarda el historial en la flash (LittleFS) y avisa por Telegram al volver.
const unsigned long NET_CHECK_MS = 30000;
const unsigned long NET_CHECK_DOWN_MS = 10000;
const unsigned long ALIVE_SAVE_MS = 600000;   // marca de vida cada 10 min (detecta cortes de luz)
const int MAX_LOG_LINES = 60;
unsigned long lastNetCheck = 0;
unsigned long lastAliveSave = 0;
int netFails = 0;
bool netDown = false;
char downType = 'I';
time_t downSince = 0;
time_t firstFailAt = 0;

bool timeValid() { return time(nullptr) > 1600000000; }

int tcpPing(const IPAddress &ip, uint16_t port, uint16_t timeoutMs = 2500) {
  WiFiClient c;
  c.setTimeout(timeoutMs);
  unsigned long t0 = millis();
  if (c.connect(ip, port)) {
    int ms = millis() - t0;
    c.stop();
    return ms;
  }
  return -1;
}

String fmtTime(time_t t) {
  struct tm tmv;
  localtime_r(&t, &tmv);
  char b[20];
  strftime(b, sizeof(b), "%d/%m %H:%M", &tmv);
  return String(b);
}

String fmtDur(long s) {
  if (s < 60) return String(s) + " s";
  if (s < 3600) return String(s / 60) + " min";
  if (s < 86400) return String(s / 3600) + " h " + String((s % 3600) / 60) + " min";
  return String(s / 86400) + " d " + String((s % 86400) / 3600) + " h";
}

const char *typeName(char t) {
  if (t == 'W') return "WiFi/router";
  if (t == 'L') return "luz (ESP sin energía)";
  return "internet";
}

std::vector<String> readLog() {
  std::vector<String> v;
  File f = LittleFS.open("/cortes.csv", "r");
  if (!f) return v;
  while (f.available()) {
    String l = f.readStringUntil('\n');
    l.trim();
    if (l.length()) v.push_back(l);
  }
  f.close();
  return v;
}

void appendLog(time_t start, time_t end, char type) {
  std::vector<String> v = readLog();
  v.push_back(String((long)start) + "," + String((long)end) + "," + type);
  size_t from = v.size() > (size_t)MAX_LOG_LINES ? v.size() - MAX_LOG_LINES : 0;
  File f = LittleFS.open("/cortes.csv", "w");
  if (!f) return;
  for (size_t i = from; i < v.size(); i++) f.println(v[i]);
  f.close();
}

void writePending(time_t since, char type) {
  File f = LittleFS.open("/pending", "w");
  if (f) { f.printf("%ld,%c\n", (long)since, type); f.close(); }
}

bool readPending(time_t &since, char &type) {
  File f = LittleFS.open("/pending", "r");
  if (!f) return false;
  String l = f.readStringUntil('\n');
  f.close();
  int c = l.indexOf(',');
  if (c < 0) return false;
  since = l.substring(0, c).toInt();
  type = l.charAt(c + 1);
  return since > 0;
}

void saveAlive() {
  File f = LittleFS.open("/alive", "w");
  if (f) { f.printf("%ld\n", (long)time(nullptr)); f.close(); }
}

time_t readAlive() {
  File f = LittleFS.open("/alive", "r");
  if (!f) return 0;
  time_t t = f.readStringUntil('\n').toInt();
  f.close();
  return t;
}

void netRecovered() {
  time_t now = time(nullptr);
  netDown = false;
  LittleFS.remove("/pending");
  if (downSince > 0) {
    appendLog(downSince, now, downType);
    reply(String("🟢 Volvió el ") + typeName(downType) + ".\nEstuvo caído " + fmtDur(now - downSince) +
          "\n(de " + fmtTime(downSince) + " a " + fmtTime(now) + ")");
  } else {
    reply(String("🟢 Volvió el ") + typeName(downType) + " (no sé desde cuándo estaba caído).");
  }
  downSince = 0;
}

void checkNet() {
  bool wifiOk = WiFi.status() == WL_CONNECTED;
  bool ok = false;
  char type = 'W';
  if (wifiOk) {
    ok = tcpPing(IPAddress(1, 1, 1, 1), 53) >= 0 || tcpPing(IPAddress(8, 8, 8, 8), 53) >= 0;
    if (!ok) type = tcpPing(WiFi.gatewayIP(), 80, 1500) >= 0 ? 'I' : 'W';
  }

  if (ok) {
    netFails = 0;
    if (netDown && timeValid()) netRecovered();  // espera a tener hora para registrar bien
    return;
  }

  netFails++;
  if (netFails == 1) firstFailAt = timeValid() ? time(nullptr) : 0;
  if (!netDown && netFails >= 2) {
    netDown = true;
    downType = type;
    downSince = firstFailAt;
    if (downSince > 0) writePending(downSince, downType);
    Serial.printf("Caida de %s detectada\n", typeName(type));
  }
}

String internetReport() {
  int ms1 = tcpPing(IPAddress(1, 1, 1, 1), 53);
  int ms2 = tcpPing(IPAddress(8, 8, 8, 8), 53);
  int msr = tcpPing(WiFi.gatewayIP(), 80, 1500);
  String s = "🌐 Internet\n";
  s += "Router: " + (msr >= 0 ? String(msr) + " ms" : String("no responde")) + "\n";
  s += "Cloudflare: " + (ms1 >= 0 ? String(ms1) + " ms" : String("sin respuesta")) + "\n";
  s += "Google: " + (ms2 >= 0 ? String(ms2) + " ms" : String("sin respuesta")) + "\n";

  std::vector<String> v = readLog();
  time_t now = time(nullptr);
  long cnt7 = 0, sum7 = 0, cnt30 = 0, sum30 = 0;
  for (auto &l : v) {
    long a = l.toInt();
    long b = l.substring(l.indexOf(',') + 1).toInt();
    if (now - a <= 7L * 86400) { cnt7++; sum7 += b - a; }
    if (now - a <= 30L * 86400) { cnt30++; sum30 += b - a; }
  }
  s += "\nÚltimos 7 días: " + String(cnt7) + " cortes, " + fmtDur(sum7);
  s += "\nÚltimos 30 días: " + String(cnt30) + " cortes, " + fmtDur(sum30);

  if (v.empty()) {
    s += "\n\nSin cortes registrados. ✅";
  } else {
    s += "\n\nÚltimos cortes:";
    int shown = 0;
    for (int i = (int)v.size() - 1; i >= 0 && shown < 10; i--, shown++) {
      String &l = v[i];
      int c1 = l.indexOf(','), c2 = l.lastIndexOf(',');
      time_t a = l.substring(0, c1).toInt();
      time_t b = l.substring(c1 + 1, c2).toInt();
      char ty = l.charAt(c2 + 1);
      s += "\n• " + fmtTime(a) + " — " + fmtDur(b - a) + " (" + typeName(ty) + ")";
    }
  }
  return s;
}

void handleMessages(int n) {
  time_t now = time(nullptr);
  for (int i = 0; i < n; i++) {
    telegramMessage &m = bot.messages[i];
    String text = m.text;
    text.trim();
    Serial.printf("Mensaje de %s (%s): %s\n", m.chat_id.c_str(), m.type.c_str(), text.c_str());

    bool authorized = m.chat_id == ALLOWED_CHAT_ID &&
                      m.from_id == ALLOWED_CHAT_ID &&
                      m.type != "callback_query";
    if (!authorized) {
      alertOwner(m.chat_id, m.from_name, text);
      continue;  // silencio total hacia el desconocido
    }

    long age = (long)now - m.date.toInt();
    if (m.date.toInt() > 0 && age > MAX_MSG_AGE_S) {
      Serial.printf("Ignorado (viejo, %ld s)\n", age);
      continue;
    }

    String t = text;
    t.toLowerCase();
    bool confirmValid = confirmPending && millis() - confirmUntil < CONFIRM_WINDOW_MS;

    if (t == "/encender" || t == "encender pc" || t == "/wake") {
      confirmPending = false;
      if (everWoke && millis() - lastWake < WAKE_COOLDOWN_MS) {
        reply("Espera unos segundos, ya se envió hace poco.");
        continue;
      }
      if (pcOnline()) { reply("🟢 La PC ya está encendida."); continue; }
      everWoke = true;
      lastWake = millis();
      sendWake();
      bootWatching = true;
      bootWatchStart = lastBootCheck = millis();
      reply("✅ Paquete mágico enviado. Te aviso cuando la PC termine de encender.");

    } else if (t == "/apagar" || t == "apagar pc") {
      if (!pcOnline()) { confirmPending = false; reply("⚫ La PC no responde (parece apagada)."); continue; }
      confirmPending = true;
      confirmUntil = millis();
      reply("¿Seguro que quieres apagar la PC? Confirma en 30 s.", CONFIRM_KEYBOARD);

    } else if (t == "/confirmar" || t == "✅ sí, apagar") {
      if (!confirmValid) { confirmPending = false; reply("No hay apagado pendiente (o expiró)."); continue; }
      confirmPending = false;
      bootWatching = false;
      if (agentRequest("SHUTDOWN", "ACK", 1500) || agentRequest("SHUTDOWN", "ACK", 1500)) {
        reply("🔻 La PC se apagará en 30 segundos.", CANCEL_KEYBOARD);
      } else {
        reply("❌ La PC no confirmó la orden de apagado.");
      }

    } else if (t == "cancelar") {
      confirmPending = false;
      reply("Cancelado.");

    } else if (t == "/cancelar" || t == "cancelar apagado") {
      confirmPending = false;
      if (agentRequest("CANCEL", "ACK", 1500)) reply("✋ Apagado cancelado.");
      else reply("❌ La PC no respondió.");

    } else if (t == "/ota") {
      confirmPending = false;
      if (!otaActive) {
        ArduinoOTA.setHostname("esp-pc");
        ArduinoOTA.setPort(8266);
        ArduinoOTA.setPassword(OTA_PASSWORD);
        ArduinoOTA.onStart([]() { Serial.println("OTA: inicio"); });
        ArduinoOTA.onEnd([]() { Serial.println("OTA: fin, reiniciando"); });
        ArduinoOTA.onError([](ota_error_t e) { Serial.printf("OTA error %u\n", e); });
        ArduinoOTA.begin(false);
        otaActive = true;
      }
      otaStart = millis();
      reply("🛠 Actualización por WiFi abierta 5 min.\nIP: " + WiFi.localIP().toString());

    } else if (t == "/internet" || t == "internet" || t == "/cortes") {
      reply(internetReport());

    } else if (t == "/borrarcortes") {
      LittleFS.remove("/cortes.csv");
      reply("Historial de cortes borrado.");

    } else if (t == "/estado" || t == "estado") {
      bool on = pcOnline();
      String s = String(on ? "🟢 PC encendida" : "⚫ PC apagada (o el agente no responde)") +
                 "\n\nESP en línea\nIP: " + WiFi.localIP().toString() +
                 "\nSeñal WiFi: " + String(WiFi.RSSI()) + " dBm" +
                 "\nEncendido hace: " + String(millis() / 60000) + " min" +
                 "\nFirmware: " + FW_VERSION;
      reply(s);

    } else {
      confirmPending = false;
      reply("Comandos:\n/encender - encender la PC\n/apagar - apagar la PC\n/estado - ver si está encendida"
            "\n/internet - latencia e historial de cortes\n/ota - actualizar el ESP por WiFi");
    }
  }
}

void setup() {
  Serial.begin(115200);
  pinMode(LED, OUTPUT);
  digitalWrite(LED, HIGH);
  delay(200);
  Serial.println("\n== ESP Wake-on-LAN (Telegram) ==");

  LittleFS.begin();
  WiFi.setAutoReconnect(true);
  connectWiFi();

  // Hora de Bolivia (UTC-4). Necesaria para TLS, firmas y registro de cortes.
  configTime("<-04>4", "pool.ntp.org", "time.google.com");
  Serial.print("Sincronizando hora");
  unsigned long t0 = millis();
  while (!timeValid() && millis() - t0 < 20000) { delay(300); Serial.print('.'); }
  Serial.println(timeValid() ? " OK" : " sin hora (sin internet?), sigo igual");

  agentUdp.begin(LOCAL_AGENT_PORT);
  secured.setTrustAnchors(&cert);
  secured.setBufferSizes(1024, 1024);

  // Corte pendiente de antes del reinicio
  time_t pSince; char pType;
  if (readPending(pSince, pType)) {
    netDown = true; downSince = pSince; downType = pType; netFails = 2;
  }
  // Corte de luz: el ESP estuvo apagado mucho mas que el intervalo de marca de vida
  time_t alive = readAlive();
  if (timeValid() && alive > 1600000000 && time(nullptr) - alive > (time_t)(ALIVE_SAVE_MS / 1000) + 300) {
    appendLog(alive, time(nullptr), 'L');
    reply("⚡ El ESP estuvo sin energía aprox. " + fmtDur(time(nullptr) - alive) +
          "\n(desde " + fmtTime(alive) + "). Posible corte de luz.");
  }
  if (timeValid()) { saveAlive(); lastAliveSave = millis(); }

  Serial.printf("PC agente: %s\n", pcOnline() ? "responde" : "no responde");
  if (timeValid()) reply(String("🔒 ESP conectado y listo.\nFirmware: ") + FW_VERSION);
  blink(2);
}

void loop() {
  // El WiFi se reconecta solo; no bloqueamos para poder medir la caida.
  if (millis() - lastNetCheck > (netDown ? NET_CHECK_DOWN_MS : NET_CHECK_MS)) {
    lastNetCheck = millis();
    checkNet();
  }
  if (timeValid() && millis() - lastAliveSave > ALIVE_SAVE_MS) {
    lastAliveSave = millis();
    saveAlive();
  }
  if (netDown || WiFi.status() != WL_CONNECTED || !timeValid()) {
    delay(50);
    return;  // sin internet no tiene sentido hablar con Telegram
  }

  if (otaActive) {
    ArduinoOTA.handle();
    if (millis() - otaStart > OTA_WINDOW_MS) {
      ArduinoOTA.end();
      otaActive = false;
      reply("🔒 Actualización por WiFi cerrada.");
    }
  }

  if (millis() - lastPoll > POLL_MS) {
    int n = bot.getUpdates(bot.last_message_received + 1);
    while (n > 0) {
      handleMessages(n);
      n = bot.getUpdates(bot.last_message_received + 1);
    }
    lastPoll = millis();
  }

  if (bootWatching && millis() - lastBootCheck > BOOT_CHECK_EVERY_MS) {
    lastBootCheck = millis();
    if (agentRequest("PING", "PONG", 900)) {
      bootWatching = false;
      reply("🟢 La PC ya encendió. Puedes conectarte por RustDesk.");
    } else if (millis() - bootWatchStart > BOOT_WATCH_MS) {
      bootWatching = false;
      reply("⚠️ La PC no respondió en 3 minutos. Puede que no haya encendido.");
    }
  }
}
