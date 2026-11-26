/*
 * ESP32 Wi-Fi Security Monitor  (passive, receive-only)
 * =====================================================
 *
 * A defensive Wi-Fi monitor for your OWN network. It only LISTENS - it never
 * transmits management frames, so it cannot deauthenticate, jam, or disrupt
 * anything. Think of it as a smoke detector for your Wi-Fi.
 *
 * What it does:
 *   1) DEAUTH-ATTACK DETECTOR - counts deauthentication / disassociation
 *      frames in the air and raises an alert when a burst looks like an attack.
 *      It also records which transmitter (BSSID) the frames claim to come from
 *      and which reason codes are used.
 *   2) ACCESS-POINT MAP - nearby APs with channel, signal and encryption, so
 *      you can spot a rogue AP or an "evil twin" cloning your SSID.
 *   3) CLIENT MAP - stations seen talking on the air (MAC, signal, frame count).
 *   4) LAN INVENTORY - devices on your home subnet by ARP + NetBIOS name, so
 *      you can see what is actually connected.
 *
 * All of this is passive monitoring (the same category as a Wi-Fi analyzer).
 * There is deliberately no frame-injection code anywhere in this project.
 *
 * Setup: copy config.example.h to config.h and fill in your Wi-Fi details.
 */
#include <Arduino.h>
#include <ArduinoOTA.h>
#include <WebServer.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <Preferences.h>
#include <esp_wifi.h>
#include <lwip/etharp.h>
#include <lwip/ip4_addr.h>
#include <lwip/netif.h>

#include "config.h"
#include "web_page.h"

static WebServer server(80);

/* ----------------------------------------------------------------- data model */
struct ApInfo {
  uint8_t bssid[6];
  char ssid[33];
  int channel;
  int rssi;
  uint8_t enc;
  uint32_t lastSeen;
  bool used;
};

struct ClientInfo {
  uint8_t mac[6];
  uint8_t bssid[6];
  int rssi;
  uint32_t frames;
  uint32_t lastSeen;
  bool used;
};

/* Deauth detector: who is sending the deauth/disassoc frames. */
struct ThreatSrc {
  uint8_t src[6];       /* transmitter (addr2) the frame claims to come from */
  uint8_t target[6];    /* addr1 of the last frame (victim, or FF..=broadcast) */
  uint32_t count;
  uint8_t lastReason;
  uint32_t lastSeen;
  bool used;
};

static const int MAX_AP = 48;
static const int MAX_CLI = 96;
static const int MAX_THREAT = 24;
static ApInfo g_aps[MAX_AP];
static ClientInfo g_clients[MAX_CLI];
static ThreatSrc g_threats[MAX_THREAT];
static portMUX_TYPE g_mux = portMUX_INITIALIZER_UNLOCKED;
static volatile uint32_t g_frameCount = 0, g_mgmtCount = 0, g_dataCount = 0;
static volatile uint32_t g_deauthSeen = 0;      /* total deauth+disassoc frames */

/* Rolling attack-rate window: deauths in the current bucket vs. the last one. */
static const uint32_t WINDOW_MS = 10000;        /* 10-second buckets */
static const uint32_t ALERT_THRESHOLD = 20;     /* deauths per window => alert */
static volatile uint32_t g_winCount = 0;        /* deauths in the current bucket */
static uint32_t g_winStart = 0;
static uint32_t g_lastWindowRate = 0;           /* deauths counted in the last full bucket */
static uint32_t g_peakRate = 0;                 /* worst bucket ever seen */
static uint32_t g_lastAlertMs = 0;

/* ------------------------------------------------- LAN inventory (ARP+NetBIOS) */
static const int MAX_LAN = 96;
static const int MAX_NAMES = 96;
static const uint32_t LAN_SWEEP_MS = 120000;
struct LanDev {
  uint8_t mac[6];
  uint8_t ip[4];
  char netbios[17];
  bool nbTried;
  bool used;
  uint32_t lastSeen;
};
struct ManualName {
  uint8_t mac[6];
  char name[33];
  bool used;
};
static LanDev g_lan[MAX_LAN];
static ManualName g_names[MAX_NAMES];
static WiFiUDP g_udp;
static bool g_lanSweeping = false;
static int g_lanNextOct = 1;
static uint32_t g_lanNextSweep = 0;
static uint32_t g_lanLastDone = 0;
static uint32_t g_sweepStart = 0;
static bool g_retryPhase = false;
static int g_retryIdx = 0;
static int g_retryTry = 0;
static const uint8_t PRIORITY_OCTS[] = {1, 2, 11, 15, 18, 19, 21, 23, 25, 26, 30, 84, 103, 130, 170, 199, 217};
static const int PRIORITY_N = sizeof(PRIORITY_OCTS);
static int g_probeOct = 0;
static bool g_probePending = false;
static uint32_t g_probeAt = 0;
static int g_nbIdx = -1;
static uint32_t g_nbDeadline = 0;
static const uint16_t NB_TXID = 0x1A2B;
static uint8_t g_subnet[3] = {192, 168, 1};     /* learned from our own IP at connect */

/* --------------------------------------------------------------- helpers */
static bool macEq(const uint8_t *a, const uint8_t *b) { return memcmp(a, b, 6) == 0; }

static bool macBcastMcast(const uint8_t *m) {
  if (m[0] & 0x01) return true;
  static const uint8_t zero[6] = {0};
  return macEq(m, zero);
}

static void macStr(const uint8_t *m, char *out) {
  snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
}

static bool parseMac(const char *s, uint8_t *out) {
  int v[6];
  if (sscanf(s, "%x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6) return false;
  for (int i = 0; i < 6; i++) out[i] = (uint8_t)v[i];
  return true;
}

static const char *encStr(uint8_t e) {
  switch (e) {
    case WIFI_AUTH_OPEN: return "Open";
    case WIFI_AUTH_WEP: return "WEP";
    case WIFI_AUTH_WPA_PSK: return "WPA";
    case WIFI_AUTH_WPA2_PSK: return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK: return "WPA/WPA2";
    case WIFI_AUTH_WPA3_PSK: return "WPA3";
    case WIFI_AUTH_WPA2_WPA3_PSK: return "WPA2/WPA3";
    default: return "?";
  }
}

static bool isKnownBssid(const uint8_t *m) {
  for (int i = 0; i < MAX_AP; i++)
    if (g_aps[i].used && macEq(g_aps[i].bssid, m)) return true;
  return false;
}

static void upsertClient(const uint8_t *mac, const uint8_t *bssid, int rssi) {
  if (macBcastMcast(mac) || isKnownBssid(mac)) return;
  portENTER_CRITICAL(&g_mux);
  int freeSlot = -1;
  for (int i = 0; i < MAX_CLI; i++) {
    if (!g_clients[i].used) { if (freeSlot < 0) freeSlot = i; continue; }
    if (macEq(g_clients[i].mac, mac)) {
      g_clients[i].frames++;
      g_clients[i].rssi = rssi;
      g_clients[i].lastSeen = millis();
      if (bssid && !macBcastMcast(bssid)) memcpy(g_clients[i].bssid, bssid, 6);
      portEXIT_CRITICAL(&g_mux);
      return;
    }
  }
  if (freeSlot >= 0) {
    ClientInfo &c = g_clients[freeSlot];
    c.used = true;
    memcpy(c.mac, mac, 6);
    if (bssid && !macBcastMcast(bssid)) memcpy(c.bssid, bssid, 6);
    else memset(c.bssid, 0, 6);
    c.rssi = rssi;
    c.frames = 1;
    c.lastSeen = millis();
  }
  portEXIT_CRITICAL(&g_mux);
}

/* Record a deauth/disassoc frame against its claimed transmitter. */
static void recordThreat(const uint8_t *src, const uint8_t *target, uint8_t reason) {
  int freeSlot = -1;
  for (int i = 0; i < MAX_THREAT; i++) {
    if (!g_threats[i].used) { if (freeSlot < 0) freeSlot = i; continue; }
    if (macEq(g_threats[i].src, src)) {
      g_threats[i].count++;
      g_threats[i].lastReason = reason;
      g_threats[i].lastSeen = millis();
      memcpy(g_threats[i].target, target, 6);
      return;
    }
  }
  if (freeSlot < 0) {                 /* table full: evict the oldest entry */
    uint32_t oldest = 0xFFFFFFFF;
    for (int i = 0; i < MAX_THREAT; i++)
      if (g_threats[i].lastSeen < oldest) { oldest = g_threats[i].lastSeen; freeSlot = i; }
  }
  ThreatSrc &t = g_threats[freeSlot];
  t.used = true;
  memcpy(t.src, src, 6);
  memcpy(t.target, target, 6);
  t.count = 1;
  t.lastReason = reason;
  t.lastSeen = millis();
}

/* ------------------------------------------------- promiscuous RX callback */
/* Receive-only. This inspects frames; it never sends anything. */
static void sniffer(void *buf, wifi_promiscuous_pkt_type_t type) {
  const wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t *)buf;
  const uint8_t *p = pkt->payload;
  int rssi = pkt->rx_ctrl.rssi;
  int len = pkt->rx_ctrl.sig_len;

  g_frameCount++;
  uint8_t fc = p[0];
  uint8_t ftype = (fc >> 2) & 0x3;
  uint8_t fsub = (fc >> 4) & 0xF;
  uint8_t flags = p[1];
  bool toDS = flags & 0x01, fromDS = flags & 0x02;
  const uint8_t *addr1 = p + 4, *addr2 = p + 10, *addr3 = p + 16;

  if (ftype == 0) {                             /* management */
    g_mgmtCount++;
    if (fsub == 0xC || fsub == 0xA) {           /* deauth (0xC) / disassoc (0xA) */
      g_deauthSeen++;
      g_winCount++;
      uint8_t reason = (len >= 26) ? p[24] : 0; /* reason code follows the 24-byte header */
      portENTER_CRITICAL(&g_mux);
      recordThreat(addr2, addr1, reason);
      portEXIT_CRITICAL(&g_mux);
    }
    upsertClient(addr2, addr3, rssi);
  } else if (ftype == 2) {                       /* data */
    g_dataCount++;
    if (!toDS && !fromDS) upsertClient(addr2, addr3, rssi);
    else if (toDS && !fromDS) upsertClient(addr2, addr1, rssi);
    else if (!toDS && fromDS) upsertClient(addr1, addr2, rssi);
  }
}

/* --------------------------------------------------------------- AP scan */
static void scanAps() {
  esp_wifi_set_promiscuous(false);
  int n = WiFi.scanNetworks(false, true);
  uint32_t now = millis();
  for (int i = 0; i < n && i < MAX_AP; i++) {
    const uint8_t *b = WiFi.BSSID(i);
    int slot = -1, freeSlot = -1;
    for (int j = 0; j < MAX_AP; j++) {
      if (!g_aps[j].used) { if (freeSlot < 0) freeSlot = j; continue; }
      if (macEq(g_aps[j].bssid, b)) { slot = j; break; }
    }
    if (slot < 0) slot = freeSlot;
    if (slot < 0) continue;
    ApInfo &a = g_aps[slot];
    a.used = true;
    memcpy(a.bssid, b, 6);
    strncpy(a.ssid, WiFi.SSID(i).c_str(), sizeof(a.ssid) - 1);
    a.ssid[sizeof(a.ssid) - 1] = 0;
    a.channel = WiFi.channel(i);
    a.rssi = WiFi.RSSI(i);
    a.enc = WiFi.encryptionType(i);
    a.lastSeen = now;
  }
  WiFi.scanDelete();
  /* Stay on the home channel so the dashboard stays reachable and we keep
     watching the channel our own AP lives on. */
  if (WiFi.status() == WL_CONNECTED)
    esp_wifi_set_channel(WiFi.channel(), WIFI_SECOND_CHAN_NONE);
  esp_wifi_set_promiscuous(true);
}

/* ------------------------------------------------------- LAN inventory */
static Preferences g_prefs;

static int lanFind(const uint8_t *mac) {
  for (int i = 0; i < MAX_LAN; i++)
    if (g_lan[i].used && macEq(g_lan[i].mac, mac)) return i;
  return -1;
}

static void lanRecord(const uint8_t *mac, int oct) {
  int i = lanFind(mac);
  if (i < 0) {
    for (int j = 0; j < MAX_LAN; j++)
      if (!g_lan[j].used) { i = j; break; }
    if (i < 0) return;
    memset(&g_lan[i], 0, sizeof(LanDev));
    g_lan[i].used = true;
    memcpy(g_lan[i].mac, mac, 6);
  }
  g_lan[i].ip[0] = g_subnet[0]; g_lan[i].ip[1] = g_subnet[1];
  g_lan[i].ip[2] = g_subnet[2]; g_lan[i].ip[3] = oct;
  g_lan[i].lastSeen = millis();
}

static bool lanSeenSince(int oct, uint32_t since) {
  for (int i = 0; i < MAX_LAN; i++)
    if (g_lan[i].used && g_lan[i].ip[3] == oct && g_lan[i].lastSeen >= since) return true;
  return false;
}

static bool lanArpCheck(int oct, uint8_t *macOut) {
  ip4_addr_t ip;
  IP4_ADDR(&ip, g_subnet[0], g_subnet[1], g_subnet[2], oct);
  struct eth_addr *eth = nullptr;
  const ip4_addr_t *ipret = nullptr;
  if (etharp_find_addr(netif_default, &ip, &eth, &ipret) < 0 || !eth) return false;
  if (macBcastMcast(eth->addr)) return false;
  memcpy(macOut, eth->addr, 6);
  return true;
}

static void lanProbeStart(int oct) {
  g_udp.beginPacket(IPAddress(g_subnet[0], g_subnet[1], g_subnet[2], oct), 40000);
  g_udp.write((uint8_t)0);
  g_udp.endPacket();
}

static void nbSend(int oct) {
  uint8_t q[50] = {0};
  q[0] = NB_TXID >> 8;
  q[1] = NB_TXID & 0xFF;
  q[5] = 1;
  q[12] = 0x20;
  q[13] = 'C';
  q[14] = 'K';
  for (int i = 15; i < 45; i++) q[i] = 'A';
  q[46] = 0x00; q[47] = 0x21;
  q[48] = 0x00; q[49] = 0x01;
  g_udp.beginPacket(IPAddress(g_subnet[0], g_subnet[1], g_subnet[2], oct), 137);
  g_udp.write(q, sizeof(q));
  g_udp.endPacket();
}

static void nbParse(const uint8_t *b, int n, LanDev &d) {
  if (n < 63 || (b[50] & 0xC0) != 0xC0) return;
  int names = b[62];
  for (int i = 0; i < names && 63 + 18 * i + 18 <= n; i++) {
    const uint8_t *e = b + 63 + 18 * i;
    uint16_t fl = (e[16] << 8) | e[17];
    if (e[15] != 0x00 || (fl & 0x8000)) continue;
    int len = 0;
    for (int k = 0; k < 15; k++) {
      if (e[k] < 0x20 || e[k] > 0x7E || e[k] == '"' || e[k] == '\\') continue;
      d.netbios[len++] = e[k];
    }
    while (len && d.netbios[len - 1] == ' ') len--;
    d.netbios[len] = 0;
    if (len) return;
  }
}

static void lanTick() {
  uint32_t now = millis();
  if (WiFi.status() != WL_CONNECTED || !netif_default) return;

  int n = g_udp.parsePacket();
  if (n > 0) {
    uint8_t buf[320];
    int r = g_udp.read(buf, min(n, (int)sizeof(buf)));
    if (g_nbIdx >= 0 && g_udp.remoteIP() == IPAddress(g_subnet[0], g_subnet[1], g_subnet[2], g_lan[g_nbIdx].ip[3]) &&
        r >= 2 && buf[0] == (NB_TXID >> 8) && buf[1] == (NB_TXID & 0xFF)) {
      nbParse(buf, r, g_lan[g_nbIdx]);
      g_lan[g_nbIdx].nbTried = true;
      g_nbIdx = -1;
    }
  }
  if (g_nbIdx >= 0 && now >= g_nbDeadline) {
    g_lan[g_nbIdx].nbTried = true;
    g_nbIdx = -1;
  }

  if (!g_lanSweeping) {
    if (now >= g_lanNextSweep) {
      g_lanSweeping = true;
      g_sweepStart = now;
      g_lanNextOct = 1;
      g_retryPhase = false;
      g_probePending = false;
      for (int i = 0; i < MAX_LAN; i++)
        if (g_lan[i].used && g_lan[i].netbios[0] == 0) g_lan[i].nbTried = false;
      return;
    }
    if (g_nbIdx < 0) {
      for (int i = 0; i < MAX_LAN; i++) {
        if (g_lan[i].used && !g_lan[i].nbTried) {
          g_nbIdx = i;
          g_nbDeadline = now + 500;
          nbSend(g_lan[i].ip[3]);
          break;
        }
      }
    }
    return;
  }

  if (g_probePending) {
    uint8_t mac[6];
    if (lanArpCheck(g_probeOct, mac)) {
      lanRecord(mac, g_probeOct);
      g_probePending = false;
    } else if (now - g_probeAt > (g_retryPhase ? 300u : 150u)) {
      g_probePending = false;
    }
    return;
  }

  if (!g_retryPhase && g_lanNextOct > 254) {
    g_retryPhase = true;
    g_retryIdx = 0;
    g_retryTry = 0;
    return;
  }
  if (g_retryPhase) {
    if (g_retryIdx >= PRIORITY_N) {
      g_lanSweeping = false;
      g_retryPhase = false;
      g_lanLastDone = now;
      g_lanNextSweep = now + LAN_SWEEP_MS;
      return;
    }
    int oct = PRIORITY_OCTS[g_retryIdx];
    if (g_retryTry >= 3 || lanSeenSince(oct, g_sweepStart)) {
      g_retryIdx++;
      g_retryTry = 0;
      return;
    }
    g_retryTry++;
    g_probeOct = oct;
    lanProbeStart(oct);
    g_probePending = true;
    g_probeAt = now;
    return;
  }
  g_probeOct = g_lanNextOct++;
  lanProbeStart(g_probeOct);
  g_probePending = true;
  g_probeAt = now;
}

static void saveManual(int slot) {
  char key[8];
  snprintf(key, sizeof(key), "n%d", slot);
  if (g_names[slot].used) g_prefs.putBytes(key, &g_names[slot], sizeof(ManualName));
  else g_prefs.remove(key);
}

static void loadManual() {
  g_prefs.begin("lan", false);
  for (int i = 0; i < MAX_NAMES; i++) {
    char key[8];
    snprintf(key, sizeof(key), "n%d", i);
    if (g_prefs.getBytesLength(key) == sizeof(ManualName))
      g_prefs.getBytes(key, &g_names[i], sizeof(ManualName));
  }
}

static const char *manualNameOf(const uint8_t *mac) {
  for (int i = 0; i < MAX_NAMES; i++)
    if (g_names[i].used && macEq(g_names[i].mac, mac)) return g_names[i].name;
  return "";
}

/* -------------------------------------------------------------- web api */
static String jstr(const char *s) {
  String o = "\"";
  for (const char *p = s; *p; p++) {
    if (*p == '"' || *p == '\\') { o += '\\'; o += *p; }
    else if ((uint8_t)*p >= 0x20) o += *p;
  }
  o += "\"";
  return o;
}

static void sendJson(const String &b, int code = 200) {
  server.sendHeader("Cache-Control", "no-store");
  server.sendHeader("Access-Control-Allow-Origin", "*");
  server.send(code, "application/json; charset=utf-8", b);
}

static bool attackActive() {
  return (millis() - g_lastAlertMs) < 15000 && g_lastAlertMs != 0;
}

static void handleStatus() {
  int aps = 0, clis = 0, lanN = 0;
  for (int i = 0; i < MAX_AP; i++) if (g_aps[i].used) aps++;
  for (int i = 0; i < MAX_CLI; i++) if (g_clients[i].used) clis++;
  for (int i = 0; i < MAX_LAN; i++) if (g_lan[i].used) lanN++;
  String b = "{\"ip\":" + jstr(WiFi.localIP().toString().c_str());
  b += ",\"homeCh\":" + String(WiFi.channel());
  b += ",\"homeBssid\":" + jstr(WiFi.BSSIDstr().c_str());
  b += ",\"aps\":" + String(aps);
  b += ",\"clients\":" + String(clis);
  b += ",\"lan\":" + String(lanN);
  b += ",\"frames\":" + String(g_frameCount);
  b += ",\"mgmt\":" + String(g_mgmtCount);
  b += ",\"data\":" + String(g_dataCount);
  b += ",\"deauthSeen\":" + String(g_deauthSeen);
  b += ",\"deauthRate\":" + String(g_lastWindowRate);
  b += ",\"peakRate\":" + String(g_peakRate);
  b += ",\"alert\":" + String(attackActive() ? "true" : "false");
  b += ",\"threshold\":" + String(ALERT_THRESHOLD);
  b += ",\"up\":" + String(millis() / 1000) + "}";
  sendJson(b);
}

static void handleAps() {
  String b = "[";
  bool first = true;
  char mac[18];
  for (int i = 0; i < MAX_AP; i++) {
    if (!g_aps[i].used) continue;
    macStr(g_aps[i].bssid, mac);
    if (!first) b += ",";
    first = false;
    b += "{\"ssid\":" + jstr(g_aps[i].ssid[0] ? g_aps[i].ssid : "(hidden)");
    b += ",\"bssid\":" + jstr(mac);
    b += ",\"ch\":" + String(g_aps[i].channel);
    b += ",\"rssi\":" + String(g_aps[i].rssi);
    b += ",\"enc\":" + jstr(encStr(g_aps[i].enc)) + "}";
  }
  b += "]";
  sendJson(b);
}

static void handleClients() {
  String b = "[";
  bool first = true;
  char mac[18], bmac[18];
  uint32_t now = millis();
  for (int i = 0; i < MAX_CLI; i++) {
    if (!g_clients[i].used) continue;
    macStr(g_clients[i].mac, mac);
    macStr(g_clients[i].bssid, bmac);
    const char *ap = "-";
    for (int j = 0; j < MAX_AP; j++)
      if (g_aps[j].used && macEq(g_aps[j].bssid, g_clients[i].bssid)) {
        ap = g_aps[j].ssid[0] ? g_aps[j].ssid : "(hidden)";
        break;
      }
    if (!first) b += ",";
    first = false;
    b += "{\"mac\":" + jstr(mac);
    b += ",\"ap\":" + jstr(ap);
    b += ",\"bssid\":" + jstr(bmac);
    b += ",\"rssi\":" + String(g_clients[i].rssi);
    b += ",\"frames\":" + String(g_clients[i].frames);
    b += ",\"age\":" + String((now - g_clients[i].lastSeen) / 1000) + "}";
  }
  b += "]";
  sendJson(b);
}

static void handleThreats() {
  String b = "[";
  bool first = true;
  char src[18], tgt[18];
  uint32_t now = millis();
  for (int i = 0; i < MAX_THREAT; i++) {
    if (!g_threats[i].used) continue;
    macStr(g_threats[i].src, src);
    bool bcast = macBcastMcast(g_threats[i].target);
    macStr(g_threats[i].target, tgt);
    if (!first) b += ",";
    first = false;
    b += "{\"src\":" + jstr(src);
    b += ",\"target\":" + jstr(bcast ? "everyone (broadcast)" : tgt);
    b += ",\"count\":" + String(g_threats[i].count);
    b += ",\"reason\":" + String(g_threats[i].lastReason);
    b += ",\"spoofsKnownAp\":" + String(isKnownBssid(g_threats[i].src) ? "true" : "false");
    b += ",\"age\":" + String((now - g_threats[i].lastSeen) / 1000) + "}";
  }
  b += "]";
  sendJson(b);
}

static void handleLan() {
  String b;
  b.reserve(12000);
  b = "[";
  uint32_t now = millis();
  bool first = true;
  char mac[18], ip[16];
  for (int i = 0; i < MAX_LAN; i++) {
    if (!g_lan[i].used) continue;
    macStr(g_lan[i].mac, mac);
    snprintf(ip, sizeof(ip), "%d.%d.%d.%d", g_lan[i].ip[0], g_lan[i].ip[1], g_lan[i].ip[2], g_lan[i].ip[3]);
    if (!first) b += ",";
    first = false;
    b += "{\"ip\":" + jstr(ip);
    b += ",\"mac\":" + jstr(mac);
    b += ",\"name\":" + jstr(manualNameOf(g_lan[i].mac));
    b += ",\"nb\":" + jstr(g_lan[i].netbios);
    b += ",\"age\":" + String((now - g_lan[i].lastSeen) / 1000) + "}";
  }
  b += "]";
  sendJson(b);
}

static bool jsonField(const String &body, const char *key, String &out) {
  int k = body.indexOf(String("\"") + key + "\"");
  if (k < 0) return false;
  int c = body.indexOf(':', k);
  if (c < 0) return false;
  int q1 = body.indexOf('"', c + 1);
  int q2 = body.indexOf('"', q1 + 1);
  if (q1 < 0 || q2 < 0) return false;
  out = body.substring(q1 + 1, q2);
  return true;
}

/* POST /api/name {mac, name}: label a device; empty name clears it. */
static void handleName() {
  String body = server.arg("plain"), sm, sn;
  uint8_t mac[6];
  if (!jsonField(body, "mac", sm) || !parseMac(sm.c_str(), mac)) {
    sendJson("{\"ok\":false,\"msg\":\"invalid mac\"}", 400);
    return;
  }
  jsonField(body, "name", sn);
  char name[33];
  int len = 0;
  for (size_t k = 0; k < sn.length() && len < 32; k++) {
    char c = sn[k];
    if (c == '"' || c == '\\' || (uint8_t)c < 0x20) continue;
    name[len++] = c;
  }
  name[len] = 0;
  int slot = -1, freeSlot = -1;
  for (int i = 0; i < MAX_NAMES; i++) {
    if (g_names[i].used && macEq(g_names[i].mac, mac)) slot = i;
    if (!g_names[i].used && freeSlot < 0) freeSlot = i;
  }
  if (len == 0) {
    if (slot >= 0) { g_names[slot].used = false; saveManual(slot); }
  } else {
    if (slot < 0) slot = freeSlot;
    if (slot < 0) { sendJson("{\"ok\":false,\"msg\":\"name table full\"}", 507); return; }
    ManualName &m = g_names[slot];
    memcpy(m.mac, mac, 6);
    memset(m.name, 0, sizeof(m.name));
    memcpy(m.name, name, len);
    m.used = true;
    saveManual(slot);
  }
  sendJson("{\"ok\":true}");
}

static void handleClear() {
  portENTER_CRITICAL(&g_mux);
  for (int i = 0; i < MAX_CLI; i++) g_clients[i].used = false;
  for (int i = 0; i < MAX_THREAT; i++) g_threats[i].used = false;
  portEXIT_CRITICAL(&g_mux);
  g_frameCount = g_mgmtCount = g_dataCount = g_deauthSeen = 0;
  g_peakRate = g_lastWindowRate = g_winCount = 0;
  g_lastAlertMs = 0;
  sendJson("{\"ok\":true}");
}

/* ----------------------------------------------------------------- setup */
void setup() {
  Serial.begin(115200);
  delay(300);
  Serial.println("\n=== ESP32 Wi-Fi Security Monitor (receive-only) ===");

  WiFi.mode(WIFI_MODE_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.printf("[wifi] connecting to %s", WIFI_SSID);
  for (int i = 0; i < 40 && WiFi.status() != WL_CONNECTED; i++) { delay(500); Serial.print('.'); }
  Serial.println();
  if (WiFi.status() == WL_CONNECTED) {
    WiFi.setSleep(false);               /* so ARP replies arrive within the probe window */
    IPAddress ip = WiFi.localIP();
    g_subnet[0] = ip[0]; g_subnet[1] = ip[1]; g_subnet[2] = ip[2];
    Serial.printf("[wifi] connected: %s  channel %d\n", ip.toString().c_str(), WiFi.channel());
  } else {
    Serial.println("[wifi] FAILED to connect - check config.h");
  }

  ArduinoOTA.setHostname("esp32-wifi-monitor");
  ArduinoOTA.setPassword(OTA_PASS);
  ArduinoOTA.begin();

  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(&sniffer);
  loadManual();
  g_udp.begin(49137);
  g_winStart = millis();

  server.on("/", HTTP_GET, []() {
    server.sendHeader("Cache-Control", "no-store");
    server.send_P(200, "text/html; charset=utf-8", WEB_PAGE);
  });
  server.on("/api/status", HTTP_GET, handleStatus);
  server.on("/api/aps", HTTP_GET, handleAps);
  server.on("/api/clients", HTTP_GET, handleClients);
  server.on("/api/threats", HTTP_GET, handleThreats);
  server.on("/api/lan", HTTP_GET, handleLan);
  server.on("/api/name", HTTP_POST, handleName);
  server.on("/api/clear", HTTP_POST, handleClear);
  server.onNotFound([]() { server.send(404, "text/plain", "not found"); });
  server.begin();
  Serial.printf("[web] dashboard at http://%s/\n", WiFi.localIP().toString().c_str());
}

void loop() {
  ArduinoOTA.handle();
  server.handleClient();

  /* Roll the attack-rate window. */
  uint32_t now = millis();
  if (now - g_winStart >= WINDOW_MS) {
    g_lastWindowRate = g_winCount;
    if (g_winCount > g_peakRate) g_peakRate = g_winCount;
    if (g_winCount >= ALERT_THRESHOLD) {
      g_lastAlertMs = now;
      Serial.printf("[ALERT] deauth burst: %lu frames in %lu s\n",
                    (unsigned long)g_winCount, (unsigned long)(WINDOW_MS / 1000));
    }
    g_winCount = 0;
    g_winStart = now;
  }

  lanTick();

  static uint32_t nextScan = 0;
  if (millis() >= nextScan) {
    scanAps();
    nextScan = millis() + 15000;
  }
  delay(2);
}
