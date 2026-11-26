/* Dashboard served at http://<device-ip>/ - edit the HTML below and re-flash. */
#pragma once
#include <pgmspace.h>

static const char WEB_PAGE[] PROGMEM = R"HTML(<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Wi-Fi Security Monitor</title>
<style>
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; }
  body { margin:0; font:15px/1.4 system-ui,Segoe UI,Roboto,sans-serif;
         background:#0f1115; color:#e8eaed; }
  header { padding:14px 18px; background:#161a21; border-bottom:1px solid #262c38; }
  h1 { margin:0; font-size:17px; font-weight:600; }
  .sub { color:#8b93a1; font-size:12px; margin-top:2px; }
  #banner { margin:14px 18px; padding:16px 18px; border-radius:12px; font-weight:600;
            display:flex; align-items:center; gap:12px; font-size:17px; }
  .safe { background:#0f2a18; color:#5ee08a; border:1px solid #1d5436; }
  .alarm { background:#2c1013; color:#ff6b74; border:1px solid #5a1d22;
           animation:pulse 1s infinite; }
  @keyframes pulse { 50% { opacity:.6; } }
  #banner .dot { width:12px; height:12px; border-radius:50%; background:currentColor; }
  .cards { display:flex; flex-wrap:wrap; gap:10px; margin:0 18px; }
  .card { background:#161a21; border:1px solid #262c38; border-radius:10px;
          padding:10px 14px; min-width:120px; flex:1; }
  .card .n { font-size:22px; font-weight:700; }
  .card .l { color:#8b93a1; font-size:12px; }
  .card.warn .n { color:#ff6b74; }
  section { margin:18px; }
  h2 { font-size:13px; text-transform:uppercase; letter-spacing:.05em; color:#8b93a1;
       border-bottom:1px solid #262c38; padding-bottom:6px; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th,td { text-align:left; padding:6px 8px; border-bottom:1px solid #1e2430; }
  th { color:#8b93a1; font-weight:500; }
  td.mac { font-family:ui-monospace,Consolas,monospace; font-size:12px; }
  tr.me td { color:#5ee08a; }
  tr.attack td { color:#ff6b74; }
  .pill { padding:1px 7px; border-radius:20px; font-size:11px; background:#232a36; }
  .muted { color:#6b7280; }
  button { background:#232a36; color:#e8eaed; border:1px solid #333c4a; border-radius:7px;
           padding:5px 11px; cursor:pointer; font-size:13px; }
  button:hover { background:#2c3542; }
  input { background:#0f1115; color:#e8eaed; border:1px solid #333c4a; border-radius:6px;
          padding:3px 7px; width:120px; }
  footer { margin:18px; color:#6b7280; font-size:12px; }
</style>
</head>
<body>
<header>
  <h1>Wi-Fi Security Monitor <span class="pill">receive-only</span></h1>
  <div class="sub" id="sub">connecting...</div>
</header>

<div id="banner" class="safe"><span class="dot"></span><span id="bannerText">Listening...</span></div>

<div class="cards">
  <div class="card"><div class="n" id="deauthSeen">0</div><div class="l">deauth frames seen</div></div>
  <div class="card" id="rateCard"><div class="n" id="rate">0</div><div class="l">deauth / 10s now</div></div>
  <div class="card"><div class="n" id="peak">0</div><div class="l">worst 10s burst</div></div>
  <div class="card"><div class="n" id="aps">0</div><div class="l">access points</div></div>
  <div class="card"><div class="n" id="clients">0</div><div class="l">clients seen</div></div>
  <div class="card"><div class="n" id="lan">0</div><div class="l">LAN devices</div></div>
</div>

<section>
  <h2>Deauth sources <span class="muted" id="thNote"></span></h2>
  <table><thead><tr><th>Transmitter (claimed)</th><th>Target</th><th>Frames</th><th>Reason</th><th>Spoofs a known AP?</th><th>Age</th></tr></thead>
  <tbody id="threats"><tr><td colspan="6" class="muted">none yet - good news</td></tr></tbody></table>
</section>

<section>
  <h2>Access points around you</h2>
  <table><thead><tr><th>SSID</th><th>BSSID</th><th>Ch</th><th>Signal</th><th>Encryption</th></tr></thead>
  <tbody id="apRows"></tbody></table>
</section>

<section>
  <h2>Devices on your network <button onclick="refreshLan()">rescan names</button></h2>
  <table><thead><tr><th>IP</th><th>MAC</th><th>Name (NetBIOS)</th><th>Label</th><th>Age</th></tr></thead>
  <tbody id="lanRows"></tbody></table>
</section>

<section>
  <h2>Clients on the air <button onclick="clearData()">clear</button></h2>
  <table><thead><tr><th>MAC</th><th>Associated AP</th><th>Signal</th><th>Frames</th><th>Age</th></tr></thead>
  <tbody id="cliRows"></tbody></table>
</section>

<footer>
  Passive monitor - it only listens, it never transmits. Watches the channel your own AP uses.
  Alert fires at &ge; <span id="thr">20</span> deauth/disassoc frames in 10 seconds.
</footer>

<script>
let homeBssid = "";
const esc = s => (s==null?"":String(s)).replace(/[<>&]/g, c => ({'<':'&lt;','>':'&gt;','&':'&amp;'}[c]));
async function j(u, o){ const r = await fetch(u, o); return r.json(); }

async function tick(){
  try {
    const s = await j('/api/status');
    homeBssid = s.homeBssid;
    document.getElementById('sub').textContent =
      `${s.ip}  -  home channel ${s.homeCh} (${s.homeBssid})  -  up ${s.up}s`;
    document.getElementById('deauthSeen').textContent = s.deauthSeen;
    document.getElementById('rate').textContent = s.deauthRate;
    document.getElementById('peak').textContent = s.peakRate;
    document.getElementById('aps').textContent = s.aps;
    document.getElementById('clients').textContent = s.clients;
    document.getElementById('lan').textContent = s.lan;
    document.getElementById('thr').textContent = s.threshold;
    document.getElementById('rateCard').className = s.deauthRate>0 ? 'card warn' : 'card';
    const b = document.getElementById('banner'), t = document.getElementById('bannerText');
    if (s.alert){ b.className='banner alarm'; b.classList.add('alarm'); b.className='alarm';
      t.textContent = 'DEAUTH ATTACK DETECTED - something is trying to knock devices off Wi-Fi'; }
    else { b.className='safe'; t.textContent = 'No deauth attack right now'; }
  } catch(e){}
}

async function loadThreats(){
  const a = await j('/api/threats');
  const note = document.getElementById('thNote');
  note.textContent = a.length ? `(${a.length})` : '';
  const tb = document.getElementById('threats');
  if (!a.length){ tb.innerHTML = '<tr><td colspan="6" class="muted">none yet - good news</td></tr>'; return; }
  a.sort((x,y)=>y.count-x.count);
  tb.innerHTML = a.map(t =>
    `<tr class="attack"><td class="mac">${esc(t.src)}</td><td>${esc(t.target)}</td>`+
    `<td>${t.count}</td><td>${t.reason}</td>`+
    `<td>${t.spoofsKnownAp?'<b>yes - evil twin?</b>':'no'}</td><td>${t.age}s</td></tr>`).join('');
}

async function loadAps(){
  const a = await j('/api/aps');
  a.sort((x,y)=>y.rssi-x.rssi);
  document.getElementById('apRows').innerHTML = a.map(p =>
    `<tr class="${p.bssid===homeBssid?'me':''}"><td>${esc(p.ssid)}</td>`+
    `<td class="mac">${esc(p.bssid)}</td><td>${p.ch}</td><td>${p.rssi} dBm</td>`+
    `<td>${esc(p.enc)}</td></tr>`).join('');
}

async function loadClients(){
  const a = await j('/api/clients');
  a.sort((x,y)=>y.frames-x.frames);
  document.getElementById('cliRows').innerHTML = a.map(c =>
    `<tr><td class="mac">${esc(c.mac)}</td><td>${esc(c.ap)}</td><td>${c.rssi} dBm</td>`+
    `<td>${c.frames}</td><td>${c.age}s</td></tr>`).join('');
}

async function loadLan(){
  const a = await j('/api/lan');
  a.sort((x,y)=>(x.ip.split('.').map(Number).pop())-(y.ip.split('.').map(Number).pop()));
  document.getElementById('lanRows').innerHTML = a.map(d =>
    `<tr><td>${esc(d.ip)}</td><td class="mac">${esc(d.mac)}</td><td>${esc(d.nb)||'<span class=muted>-</span>'}</td>`+
    `<td><input value="${esc(d.name)}" data-mac="${esc(d.mac)}" onchange="saveName(this)" placeholder="add label"></td>`+
    `<td>${d.age}s</td></tr>`).join('');
}

async function saveName(el){
  await j('/api/name', {method:'POST', body:JSON.stringify({mac:el.dataset.mac, name:el.value})});
}
async function clearData(){ await j('/api/clear', {method:'POST'}); loadClients(); loadThreats(); }
function refreshLan(){ loadLan(); }

tick(); loadThreats(); loadAps(); loadClients(); loadLan();
setInterval(tick, 1500);
setInterval(loadThreats, 2000);
setInterval(loadAps, 8000);
setInterval(loadClients, 4000);
setInterval(loadLan, 6000);
</script>
</body>
</html>)HTML";
