<div align="center">

# 📡 ESP32 Wi-Fi Security Monitor

**A smoke detector for your Wi-Fi.** An ESP32 that quietly listens to the air and tells you when someone is running a **deauthentication attack** against your network — plus maps the access points, clients and devices around you. **Receive-only: it never transmits, so it can't jam, deauth or disrupt anything.**

[![tests](https://github.com/metinakyel21-max/esp32-wifi-monitor/actions/workflows/tests.yml/badge.svg)](https://github.com/metinakyel21-max/esp32-wifi-monitor/actions)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![ESP32](https://img.shields.io/badge/board-ESP32%20%7C%20ESP32--S3-red)
![PlatformIO](https://img.shields.io/badge/build-PlatformIO-orange)
![Receive only](https://img.shields.io/badge/radio-receive--only-blue)

<img src="assets/dashboard.png" alt="Dashboard detecting a deauth attack" width="760">

</div>

---

## What it does

A deauthentication (deauth) attack is one of the most common ways to knock devices off Wi-Fi: 802.11 management frames aren't encrypted, so an attacker can forge "you've been disconnected" frames and your phone, camera or laptop drops the connection. It's the mechanism behind most "Wi-Fi jammer" gadgets.

This project is the **defensive** side of that. A cheap ESP32 sits on your network and:

- 🚨 **Detects deauth / disassoc attacks** — counts these frames in the air and raises a loud alert when a burst crosses the threshold. It shows **which transmitter** the frames claim to come from, who they target, and the reason codes used.
- 🕵️ **Flags evil twins** — if the deauth frames spoof the BSSID of a *known* access point (classic evil-twin / rogue-AP move), the dashboard calls it out.
- 📶 **Maps nearby access points** — SSID, BSSID, channel, signal, encryption. Spot an open or cloned copy of your own network.
- 💻 **Lists devices on your LAN** — by ARP + NetBIOS name, so you can see what's actually connected and give each device a friendly label.
- 📊 **Live web dashboard** — auto-refreshing, dark-mode, phone-friendly. No app, no cloud.

### It does **not** attack

There is deliberately **no frame-injection code** in this repository. The radio is used in receive-only promiscuous mode. A [guard test](tests/test_no_transmit.py) runs in CI and **fails the build** if anything like `esp_wifi_80211_tx` ever sneaks in. You can use this on your own network without disrupting your neighbours — and without becoming the thing it detects.

## Hardware

| Part | Notes |
|---|---|
| ESP32 dev board | classic ESP32 (WROOM) or ESP32-S3. ~$5 |
| USB cable | that's it — no extra components |

## Quick start

**1. Set your Wi-Fi:**

```bash
cp firmware/src/config.example.h firmware/src/config.h
# edit config.h — your SSID and password (config.h is git-ignored)
```

**2. Flash and watch the serial monitor for the dashboard IP:**

```bash
pio run -t upload          # classic ESP32   (use -e esp32-s3 for an S3)
pio device monitor         # prints: [web] dashboard at http://192.168.x.x/
```

**3. Open that address** in a browser on the same network. Done.

Later you can re-flash wirelessly (set the IP + `OTA_PASS` in the `esp32-ota` env):

```bash
pio run -e esp32-ota -t upload
```

### Try the alert

Deauth frames legitimately appear in small numbers (roaming, power-save). To see the red banner, run any deauth tool **against your own test device** from another board — the monitor will light up, name the source, and count the burst. That is the whole point: now you can *see* the attack you previously only experienced as "the Wi-Fi keeps dropping".

## How it works

```
       802.11 frames in the air
                 │  (listen only, promiscuous RX)
                 ▼
   ESP32 ── classifies each frame ──▶ deauth/disassoc?  ──▶ rate window + source table
     │                                                          │
     │  AP scan every 15 s · ARP+NetBIOS LAN sweep              ▼
     └────────────────────────────────▶  web dashboard  ◀── alert when burst ≥ threshold
```

- The sniffer callback inspects every frame but **never sends** one. Deauth (subtype `0xC`) and disassoc (`0xA`) management frames are counted and attributed to their claimed transmitter (`addr2`).
- A rolling 10-second window measures the deauth *rate*. When it crosses `ALERT_THRESHOLD` (default 20), the dashboard banner goes red and the serial log prints an `[ALERT]`.
- To keep the dashboard reachable, the ESP stays on your home AP's channel — which is exactly where an attack on *your* network shows up.

### Tuning

In [`firmware/src/main.cpp`](firmware/src/main.cpp): `ALERT_THRESHOLD` (frames per window) and `WINDOW_MS` (window length). Lower the threshold for a twitchier alarm, raise it in noisy RF environments.

## Why WPA2 doesn't stop deauth (and what does)

WPA2 encrypts your *data*, but 802.11 *management* frames are sent in the clear, so deauth frames can't be authenticated — WPA2 can't tell a real one from a forged one. **802.11w (Protected Management Frames / PMF)**, which is mandatory in **WPA3**, signs them and blocks the attack. If this monitor shows you're being deauthed, enabling WPA3/PMF on your router is the real fix. This tool helps you *notice* that you need it.

## Tests

```bash
python -m pytest tests      # no board or toolchain required
```

The tests assert the firmware is receive-only (no injection APIs, no linker symbol-override tricks), that credentials aren't committed, and that the detector logic is present.

## Project layout

```
firmware/src/main.cpp          receive-only monitor + deauth detector
firmware/src/web_page.h         embedded dashboard (HTML/CSS/JS)
firmware/src/config.example.h   copy to config.h and add your Wi-Fi
tests/test_no_transmit.py       CI guard: proves it never transmits
platformio.ini                  build config (esp32 / esp32-s3 / OTA)
```

## Roadmap

- [ ] Push/Telegram/MQTT notification when an attack is detected
- [ ] Optional channel-hopping mode (monitor all channels; trades away dashboard uptime)
- [ ] Log attacks to flash with timestamps
- [ ] Beacon-flood and karma/probe detection

PRs welcome.

---

<details>
<summary>🇹🇷 Türkçe özet</summary>

**ESP32 Wi-Fi Güvenlik Monitörü** — Wi-Fi ağınız için bir "duman dedektörü". Ucuz bir ESP32, havayı **sessizce dinler** ve biri ağınıza **deauth saldırısı** (cihazları Wi-Fi'den düşürme) yaptığında alarm verir. Ayrıca etraftaki ağları ve ağınıza bağlı cihazları listeler.

**Yalnızca dinler, hiçbir şey yaymaz** — yani jammer/deauth yapamaz, kimseyi rahatsız etmez. Depoda saldırı/çerçeve gönderme kodu yoktur; bir test bunu her derlemede doğrular.

- Deauth/disassoc saldırılarını yakalar, **kaynağını** ve hedefini gösterir.
- Saldıran çerçeve sizin AP'nizin kimliğini taklit ediyorsa ("evil twin") uyarır.
- Etraftaki AP'leri (kanal, sinyal, şifreleme) ve ağınızdaki cihazları haritalar.
- Telefon dostu, karanlık temalı, uygulamasız web paneli.

Kurulum: `config.example.h`'yi `config.h` yapıp Wi-Fi bilgini yaz → `pio run -t upload` → seri monitördeki adresi tarayıcıda aç.

**Not:** WPA2 deauth'u engellemez (yönetim çerçeveleri şifresizdir); **WPA3/PMF** engeller. Bu araç saldırıyı *görmeni* sağlar.

</details>

## License

[MIT](LICENSE).
