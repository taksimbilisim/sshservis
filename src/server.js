import express from 'express';
import { createServer } from 'http';
import { WebSocketServer } from 'ws';
import { Client } from 'ssh2';
import { randomBytes, createHmac, createHash, timingSafeEqual } from 'crypto';
import { readFileSync } from 'fs';
import { BlockList, isIP } from 'net';
import { lookup } from 'dns/promises';
import { StringDecoder } from 'string_decoder';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';

const __dirname = dirname(fileURLToPath(import.meta.url));
const app = express();
const server = createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });

const PORT = process.env.PORT || 3100;
// Güvenlik: yalnız localhost'a bağlan → yalnız reverse proxy (127.0.0.1:3100) erişir,
// port dışarı açık olsa bile internetten bağlanılamaz. HOST=0.0.0.0 ile bilinçli açılabilir.
const HOST = process.env.HOST || '127.0.0.1';
const TOKEN_SECRET = process.env.TOKEN_SECRET || randomBytes(32).toString('hex');
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '').split(',').filter(Boolean);

// --- Güvenlik ayarları: hepsinin varsayılanı KAPALI; boşken davranış eskisiyle aynıdır
// (SeyirPass ve Mobile Streamer etkilenmez). Süreç başında bir kez okunur; bozuk değer süreci
// başlatmaz (sessizce kapalı kalmaz). Ayrıntı: .env.example.

// OpenSSH SHA-256 parmak izi biçimi (ssh-keygen -l): "SHA256:" + 43 karakter base64, sonda '=' yok.
const ANA_ANAHTAR_IZI_BICIMI = /^SHA256:[A-Za-z0-9+/]{43}$/;

// GOVDE_ANAHTARI_KAPALI: /api/token ve /api/exec gövdesinde password/privateKey kabul edilmez,
// yalnız useKey:"default" (SSH_DEFAULT_KEY_PATH). Boş, "0", "false", "no", "off" dışındaki her değer açar.
const GOVDE_ANAHTARI_KAPALI = !['', '0', 'false', 'no', 'off'].includes((process.env.GOVDE_ANAHTARI_KAPALI || '').trim().toLowerCase());
// IZINLI_KOMUT_DESENI: /api/exec komutu bu düzenli ifadeye baştan sona uymalı (terminal etkilenmez).
const IZINLI_KOMUT = komutDeseniKur(process.env.IZINLI_KOMUT_DESENI);
// YASAK_HOSTLAR: virgülle ayrılmış IP ya da CIDR; /api/exec, /api/token ve /ws bu adreslere gitmez.
const YASAK_HOSTLAR = yasakHostlarKur(process.env.YASAK_HOSTLAR);
// YASAK_ANA_ANAHTARLAR: virgülle ayrılmış SSH ana anahtar parmak izleri. Sunucu bu anahtarlardan
// birini sunarsa /api/exec ve /ws bağlantıyı kullanıcı doğrulamasından ÖNCE keser (kimlik gitmez,
// komut çalışmaz). IP listesinin aksine aktarıcı (TCP relay), IPv6 ya da başka adresle atlatılamaz.
const YASAK_ANA_ANAHTARLAR = yasakAnaAnahtarlarKur(process.env.YASAK_ANA_ANAHTARLAR);
// AKIS_NABIZ_MS: /api/exec akış kipinde başka satır yazılmadan bu süre geçerse {"tur":"nabiz"} yazılır.
const AKIS_NABIZ_MS = nabizSuresiOku(process.env.AKIS_NABIZ_MS);

function nabizSuresiOku(deger) {
  if (deger === undefined || deger === '') return 15000;
  const ms = Number(deger);
  // Node zamanlayıcısı 2^31-1 ms'yi aşan süreyi 1 ms sayar (nabız seli olurdu).
  if (!Number.isInteger(ms) || ms <= 0 || ms > 2147483647) {
    throw new Error(`AKIS_NABIZ_MS geçersiz: "${deger}" (1..2147483647 ms)`);
  }
  return ms;
}

// Desen her zaman ^(?:desen)$ olarak sarılır (çapa yazılmasa da komutun tamamına uygulanır) ve
// bayraksız derlenir: m bayrağı olmadığından ^/$ yalnız komutun başı/sonudur, satır sonunda eşleşmez.
// Desen önce tek başına derlenir: "a)|(.*" gibi (?:…) grubundan kaçmaya çalışan desen derlenmez.
function komutDeseniKur(deger) {
  if (!deger) return null;
  try {
    new RegExp(deger);
    return new RegExp(`^(?:${deger})$`);
  } catch (e) {
    throw new Error(`IZINLI_KOMUT_DESENI geçersiz düzenli ifade: ${e.message}`);
  }
}

// Komutta denetim karakteri (\n, \r, \0, \t …) varsa desene bakılmadan reddedilir: kabuk bunları
// komut ayırıcı sayabilir, desen ([^;]* gibi) onları yanlışlıkla kapsasa bile ek komut geçemez.
function komutIzinliMi(komut) {
  return typeof komut === 'string' && !/[\u0000-\u001f\u007f]/.test(komut) && IZINLI_KOMUT.test(komut);
}

function yasakHostlarKur(deger) {
  const ogeler = (deger || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (ogeler.length === 0) return null;
  const liste = new BlockList();
  for (const oge of ogeler) {
    const [adres, onek, ...fazla] = oge.split('/');
    const aile = isIP(adres) === 6 ? 'ipv6' : 'ipv4';
    try {
      if (!isIP(adres) || fazla.length) throw new Error('IP ya da CIDR değil');
      if (onek === undefined) liste.addAddress(adres, aile);
      else if (/^\d{1,3}$/.test(onek)) liste.addSubnet(adres, Number(onek), aile);
      else throw new Error('önek sayı değil');
    } catch (e) {
      throw new Error(`YASAK_HOSTLAR geçersiz öğe "${oge}": ${e.message}`);
    }
  }
  return liste;
}

function yasakAnaAnahtarlarKur(deger) {
  const ogeler = (deger || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (ogeler.length === 0) return null;
  for (const oge of ogeler) {
    if (!ANA_ANAHTAR_IZI_BICIMI.test(oge)) {
      throw new Error(`YASAK_ANA_ANAHTARLAR geçersiz öğe "${oge}" (SHA256:<43 karakter base64> olmalı)`);
    }
  }
  return new Set(ogeler);
}

// Hostu YASAK_HOSTLAR'a göre denetler. Ad verilirse dns.lookup ile çözülen BÜTÜN adresler denetlenir;
// IPv4-eşlemeli IPv6 (::ffff:a.b.c.d) IPv4 kuralına takılır (BlockList). Başarıda bağlantı için
// denetlenen adresi döner: çağıran ona bağlanır, denetimle bağlantı arasında DNS değişse de liste
// atlanamaz. Çözülemeyen ad reddedilir (502 host_cozulemedi).
async function hostDenetle(host) {
  const ad = String(host);
  let adresler;
  try {
    adresler = isIP(ad) ? [{ address: ad, family: isIP(ad) }] : await lookup(ad, { all: true });
  } catch {
    return { durum: 502, hata: 'host_cozulemedi' };
  }
  if (adresler.length === 0) return { durum: 502, hata: 'host_cozulemedi' };
  const yasak = adresler.some(({ address, family }) => {
    try {
      return YASAK_HOSTLAR.check(address, family === 6 ? 'ipv6' : 'ipv4');
    } catch {
      return true;
    }
  });
  if (yasak) return { durum: 403, hata: 'yasak_host' };
  return { adres: adresler[0].address };
}

// GOVDE_ANAHTARI_KAPALI açıkken gövdede kimlik bilgisi var mı (boş değerler mevcut kodda da kullanılmaz).
function govdeAnahtariVar({ password, privateKey, useKey } = {}) {
  return Boolean(password || privateKey || (useKey && useKey !== 'default'));
}

// Ana anahtar parmak izi, OpenSSH (ssh-keygen -l) biçiminde: "SHA256:" + base64, sonda '=' yok.
// ssh2 hostVerifier'ı hostHash verilmeyince anahtarı ham (SSH tel biçimi) Buffer olarak verir.
function anahtarIzi(anahtar) {
  return 'SHA256:' + createHash('sha256').update(anahtar).digest('base64').replace(/=+$/, '');
}

// In-memory store for private keys (short-lived, cleared on restart)
const keyStore = new Map();

// Sabit-zaman string karşılaştırma (timing side-channel'ı kapatır). Sonuç `!==` ile AYNI
// (doğru geçer, yanlış reddedilir); yalnız süre sabitlenir. timingSafeEqual farklı uzunluk /
// string olmayan (undefined başlık) girdilerde throw eder → guard'la false döneriz.
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

function isOriginAllowed(origin) {
  if (!origin || ALLOWED_ORIGINS.length === 0) return true;
  return ALLOWED_ORIGINS.some((pattern) => {
    if (pattern.startsWith('*.')) {
      const domain = pattern.slice(1); // ".example.com"
      return origin.endsWith(domain) || origin === `https://${pattern.slice(2)}`;
    }
    return origin === pattern || origin === `https://${pattern}`;
  });
}

// Token format: base64(json{host,port,user,exp,sig})
// No credentials stored on this server - everything in the token

function generateToken(host, port, user, password, ttlMinutes = 30, command = '', useKey = false, anaAnahtarIzi = '') {
  const exp = Date.now() + ttlMinutes * 60 * 1000;
  const payload = { host, port, user, password, exp, command, useKey };
  // Yalnız verilirse eklenir → verilmeyince jeton eskisiyle aynı.
  if (anaAnahtarIzi) payload.anaAnahtarIzi = anaAnahtarIzi;
  const data = JSON.stringify(payload);
  const sig = createHmac('sha256', TOKEN_SECRET).update(data).digest('hex');
  return Buffer.from(JSON.stringify({ ...payload, sig })).toString('base64url');
}

function verifyToken(token) {
  try {
    const decoded = JSON.parse(Buffer.from(token, 'base64url').toString());
    const { sig, ...payload } = decoded;
    const expectedSig = createHmac('sha256', TOKEN_SECRET).update(JSON.stringify(payload)).digest('hex');
    if (!safeEqual(sig, expectedSig)) return null;
    if (Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

// API: Generate token (called by mobilencoderadmin Worker)
app.use(express.json());

app.post('/api/token', async (req, res) => {
  const authHeader = req.headers['x-api-key'];
  if (!safeEqual(authHeader, TOKEN_SECRET)) {
    return res.status(403).json({ error: 'Invalid API key' });
  }

  const { host, port, user, password, privateKey, useKey, ttl, command, anaAnahtarIzi } = req.body;
  if (GOVDE_ANAHTARI_KAPALI && govdeAnahtariVar(req.body)) {
    return res.status(400).json({ error: 'govde_anahtari_kapali' });
  }
  if (!host || !user || (!password && !privateKey && !useKey)) {
    return res.status(400).json({ error: 'host, user, and password/privateKey/useKey required' });
  }
  // İsteğe bağlı: verilirse terminal bağlantısında sunucunun ana anahtarı bununla karşılaştırılır.
  if (anaAnahtarIzi != null && anaAnahtarIzi !== '' && !(typeof anaAnahtarIzi === 'string' && ANA_ANAHTAR_IZI_BICIMI.test(anaAnahtarIzi))) {
    return res.status(400).json({ error: 'ana_anahtar_izi_gecersiz' });
  }
  if (YASAK_HOSTLAR) {
    // Jetonda istenen host kalır; /ws bağlanırken yeniden denetler (DNS arada değişebilir).
    const denetim = await hostDenetle(host);
    if (denetim.hata) return res.status(denetim.durum).json({ error: denetim.hata });
  }

  // If privateKey provided, store it temporarily and pass keyId in token
  if (privateKey) {
    const keyId = randomBytes(16).toString('hex');
    keyStore.set(keyId, { key: privateKey, expires: Date.now() + (ttl || 30) * 60 * 1000 });
    const token = generateToken(host, port || 22, user, '', ttl || 30, command || '', keyId, anaAnahtarIzi);
    const baseUrl = process.env.BASE_URL || `https://${req.headers.host}`;
    return res.json({ token, url: `${baseUrl}/?token=${token}` });
  }

  // useKey='default' means use the server's default SSH key file
  const token = generateToken(host, port || 22, user, password || '', ttl || 30, command || '', useKey || false, anaAnahtarIzi);
  const baseUrl = process.env.BASE_URL || `https://${req.headers.host}`;
  return res.json({ token, url: `${baseUrl}/?token=${token}` });
});

// Headless komut çalıştırma (salt-eklemeli; mobilestreamer'ın /api/token + /ws yolları etkilenmez).
app.post('/api/exec', async (req, res) => {
  if (!safeEqual(req.headers['x-api-key'], TOKEN_SECRET)) {
    return res.status(403).json({ error: 'Invalid API key' });
  }
  const { host, port = 22, user, useKey, password, privateKey, command, timeoutMs = 600000, akis } = req.body || {};
  if (GOVDE_ANAHTARI_KAPALI && govdeAnahtariVar(req.body || {})) {
    return res.status(400).json({ error: 'govde_anahtari_kapali' });
  }
  if (!host || !user || !command) {
    return res.status(400).json({ error: 'host, user, command required' });
  }
  if (IZINLI_KOMUT && !komutIzinliMi(command)) {
    return res.status(403).json({ error: 'komut_izinli_degil' });
  }

  const connectOpts = { host, port, username: user, readyTimeout: 15000, keepaliveInterval: 10000 };
  if (YASAK_HOSTLAR) {
    const denetim = await hostDenetle(host);
    if (denetim.hata) return res.status(denetim.durum).json({ error: denetim.hata });
    connectOpts.host = denetim.adres;
  }
  // Ana anahtar parmak izi yanıta eklenir (ilk bağlantıda kaydetmek için). Bağlantıyı yalnız
  // YASAK_ANA_ANAHTARLAR'daki bir anahtar reddeder: el sıkışma kullanıcı doğrulamasından önce kesilir.
  let anaAnahtarIzi = null;
  let yasakAnaAnahtar = false;
  connectOpts.hostVerifier = (anahtar) => {
    anaAnahtarIzi = anahtarIzi(anahtar);
    yasakAnaAnahtar = Boolean(YASAK_ANA_ANAHTARLAR?.has(anaAnahtarIzi));
    return !yasakAnaAnahtar;
  };
  if (privateKey) {
    connectOpts.privateKey = privateKey;
  } else if (useKey === 'default' && process.env.SSH_DEFAULT_KEY_PATH) {
    try {
      connectOpts.privateKey = readFileSync(process.env.SSH_DEFAULT_KEY_PATH, 'utf8');
    } catch (e) {
      return res.status(500).json({ error: 'default key read failed: ' + e.message });
    }
  }
  if (password) connectOpts.password = password;
  if (!connectOpts.privateKey && !connectOpts.password) {
    return res.status(400).json({ error: 'password, privateKey or useKey:default required' });
  }

  const started = Date.now();
  const conn = new Client();
  if (akis === true) return akisliCalistir();
  let settled = false;
  const finish = (status, payload) => {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    try { conn.end(); } catch { /* noop */ }
    res.status(status).json(payload);
  };
  const timer = setTimeout(() => finish(504, { error: 'exec timeout' }), timeoutMs);

  conn.on('ready', () => {
    conn.exec(command, (err, stream) => {
      if (err) return finish(502, { error: err.message });
      let stdout = '', stderr = '';
      stream.on('data', (d) => { stdout += d.toString(); });
      stream.stderr.on('data', (d) => { stderr += d.toString(); });
      stream.on('close', (code) => {
        finish(200, { exitCode: code ?? -1, stdout, stderr, durationMs: Date.now() - started, anaAnahtarIzi });
      });
    });
  });
  conn.on('error', (err) => {
    if (yasakAnaAnahtar) {
      console.error(`SSH reddedildi (yasak_ana_anahtar ${anaAnahtarIzi}): ${host}`);
      return finish(403, { error: 'yasak_ana_anahtar' });
    }
    finish(502, { error: err.message });
  });
  conn.connect(connectOpts);

  // Akış kipi (gövdede akis === true): Cloudflare Tunnel yanıt başlığını en çok 125 sn bekler (sonra
  // 524); kurulum komutu dakikalarca sürebilir. Doğrulama hataları yukarıda normal HTTP yanıtıyla
  // döndü; buradan sonra başlıklar hemen gider (200, NDJSON) ve her satır bir JSON nesnesidir:
  //   {"tur":"cikti","akis":"stdout"|"stderr","veri":"…"}   her çıktı parçası (UTF-8 bölünmez)
  //   {"tur":"nabiz"}                                       AKIS_NABIZ_MS boyunca başka satır yoksa
  //   {"tur":"son","exitCode":n,"durationMs":n,"anaAnahtarIzi":"SHA256:…"|null}   tamamlanınca
  //   {"tur":"hata","kod":"yasak_ana_anahtar"|"ssh_hatasi"|"zaman_asimi"|"baglanti_koptu","mesaj":"…"}
  //   baglanti_koptu: hedef bağlantısı komut sürerken koptu, çıkış durumu gelmedi → sonuç bilinmiyor.
  //   Gerçek çıkış durumu (sıfırdan farklı ya da sinyal; sinyalde exitCode -1) her zaman "son" verir.
  // Bağlı kalan istemciye son satır (son ya da hata) tam bir kez yazılır.
  // İstemci koparsa (ör. Cloudflare uzun akışı düşürür):
  //  - exec isteği gönderilmediyse (bağlanılıyor / ready öncesi) komut başlatılmaz, bağlantı kapanır;
  //  - exec isteği gönderildiyse (onay beklenirken de) SSH oturumu AÇIK kalır: çıktı okunup atılır
  //    (kur.sh SIGPIPE ile ölmesin), komut bitene ya da timeoutMs dolana kadar beklenir, sonra
  //    bağlantı kapanır. Satır yazılmaz.
  function akisliCalistir() {
    res.writeHead(200, {
      'Content-Type': 'application/x-ndjson; charset=utf-8',
      'Cache-Control': 'no-store, no-transform',
      'X-Accel-Buffering': 'no',
    });
    res.flushHeaders();

    let bitti = false; // SSH tarafı sonlandı (bağlantı kapatıldı)
    let istemciKoptu = false;
    let komutBasladi = false; // exec isteği gönderildi: uzak komut başlamış olabilir
    let kanalAcik = false; // exec onaylandı, komut sürüyor (çıkış durumu bekleniyor)
    let nabiz = null;
    let zamanAsimi = null;
    const yaz = (satir) => {
      if (bitti || istemciKoptu) return;
      res.write(JSON.stringify(satir) + '\n');
      clearTimeout(nabiz);
      nabiz = setTimeout(() => yaz({ tur: 'nabiz' }), AKIS_NABIZ_MS);
    };
    // Bağlantıyı kapatır; istemci hâlâ bağlıysa son satırı yazıp yanıtı bitirir.
    const kapat = (sonSatir) => {
      if (bitti) return;
      bitti = true;
      clearTimeout(zamanAsimi);
      clearTimeout(nabiz);
      try { conn.end(); } catch { /* noop */ }
      if (sonSatir && !istemciKoptu) res.end(JSON.stringify(sonSatir) + '\n');
    };
    const hata = (kod, mesaj) => {
      if (istemciKoptu && komutBasladi && !bitti) console.error(`Sahipsiz komut bitmedi (${kod}): ${host}`);
      kapat({ tur: 'hata', kod, mesaj });
    };

    zamanAsimi = setTimeout(() => hata('zaman_asimi', `exec timeout (${timeoutMs} ms)`), timeoutMs);
    nabiz = setTimeout(() => yaz({ tur: 'nabiz' }), AKIS_NABIZ_MS);
    res.on('close', () => {
      if (bitti) return; // normal bitiş
      istemciKoptu = true;
      clearTimeout(nabiz);
      if (komutBasladi) {
        console.error(`Akış istemcisi koptu; komut sonuna kadar sürecek: ${host}`);
      } else {
        console.error(`Akış istemcisi koptu; komut başlatılmadı: ${host}`);
        kapat(null);
      }
    });

    conn.on('ready', () => {
      if (bitti || istemciKoptu) return kapat(null); // istemci gitti: komutu başlatma
      // sshd komutu başlatıp sonra onaylar: istek gider gitmez "başladı" sayılır, onay beklenirken
      // istemci koparsa oturum kapatılmaz (yoksa başlamış kur.sh yarıda ölür).
      komutBasladi = true;
      conn.exec(command, (err, stream) => {
        if (bitti) return stream?.close(); // onay beklenirken zaman aşımı: bağlantı kapanıyor
        if (err) return hata('ssh_hatasi', err.message);
        kanalAcik = true;
        const cozucu = { stdout: new StringDecoder('utf8'), stderr: new StringDecoder('utf8') };
        // İstemci kopsa da veri dinleyicileri kalır: kanal boşaltılır, uzak komut yazarken tıkanmaz.
        const cikti = (ad, veri) => {
          if (veri) yaz({ tur: 'cikti', akis: ad, veri });
        };
        stream.on('data', (d) => cikti('stdout', cozucu.stdout.write(d)));
        stream.stderr.on('data', (d) => cikti('stderr', cozucu.stderr.write(d)));
        // ssh2 'close': çıkış durumunda kod (sayı), sinyalde null; hiç çıkış bilgisi gelmediyse
        // (hedef bağlantısı komut sürerken koptu) undefined → sonuç bilinmiyor: baglanti_koptu.
        stream.on('close', (code) => {
          kanalAcik = false;
          cikti('stdout', cozucu.stdout.end());
          cikti('stderr', cozucu.stderr.end());
          if (code === undefined) return hata('baglanti_koptu', 'SSH bağlantısı komut bitmeden koptu');
          if (istemciKoptu && !bitti) console.error(`Sahipsiz komut bitti: ${host} çıkış kodu ${code ?? -1}`);
          kapat({ tur: 'son', exitCode: code ?? -1, durationMs: Date.now() - started, anaAnahtarIzi });
        });
      });
    });
    conn.on('error', (err) => {
      if (yasakAnaAnahtar) {
        console.error(`SSH reddedildi (yasak_ana_anahtar ${anaAnahtarIzi}): ${host}`);
        return hata('yasak_ana_anahtar', 'sunucunun ana anahtarı yasak listede; komut çalıştırılmadı');
      }
      // Komut sürerken bağlantı hatası (RST, keepalive zaman aşımı): sonuç bilinmiyor.
      hata(kanalAcik ? 'baglanti_koptu' : 'ssh_hatasi', err.message);
    });
    try {
      conn.connect(connectOpts);
    } catch (e) {
      hata('ssh_hatasi', e.message); // başlıklar gitti: eşzamanlı hata da son satır olur
    }
  }
});

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// Serve static files (xterm.js frontend)
app.use(express.static(join(__dirname, '../public')));

// WebSocket: SSH proxy
wss.on('connection', (ws, req) => {
  // Check origin
  const origin = req.headers.origin;
  if (origin && !isOriginAllowed(origin)) {
    ws.close(4003, 'Origin not allowed');
    return;
  }

  // Get token from URL
  const url = new URL(req.url, 'http://localhost');
  const token = url.searchParams.get('token');

  if (!token) {
    ws.close(4001, 'Token required');
    return;
  }

  const credentials = verifyToken(token);
  if (!credentials) {
    ws.close(4002, 'Invalid or expired token');
    return;
  }
  // TOKEN_SECRET hem x-api-key hem jeton imzası: elde imzalanmış bir jeton da ayarı atlatamamalı.
  if (GOVDE_ANAHTARI_KAPALI && (credentials.password || credentials.useKey !== 'default')) {
    console.error(`SSH reddedildi (govde_anahtari_kapali): ${credentials.host}`);
    ws.send(JSON.stringify({ type: 'error', message: 'govde_anahtari_kapali' }));
    ws.close(4007, 'govde_anahtari_kapali');
    return;
  }

  console.log(`SSH connecting: ${credentials.user}@${credentials.host}:${credentials.port} useKey=${credentials.useKey} hasPassword=${!!credentials.password}`);

  const ssh = new Client();
  let stream = null;
  let anaAnahtarUyusmadi = false;
  let yasakAnaAnahtar = false;

  ssh.on('ready', () => {
    ws.send(JSON.stringify({ type: 'status', message: 'connected' }));

    ssh.shell({ term: 'xterm-256color', cols: 120, rows: 40 }, (err, s) => {
      if (err) {
        ws.send(JSON.stringify({ type: 'error', message: err.message }));
        ws.close();
        return;
      }

      stream = s;

      // Auto-run command if provided
      if (credentials.command) {
        setTimeout(() => {
          s.write(credentials.command + '\n');
        }, 500);
      }

      s.on('data', (data) => {
        if (ws.readyState === ws.OPEN) {
          ws.send(JSON.stringify({ type: 'data', data: data.toString('base64') }));
        }
      });

      s.on('close', () => {
        ws.close();
      });

      s.stderr.on('data', (data) => {
        if (ws.readyState === ws.OPEN) {
          ws.send(JSON.stringify({ type: 'data', data: data.toString('base64') }));
        }
      });
    });
  });

  ssh.on('error', (err) => {
    if (yasakAnaAnahtar) {
      console.error(`SSH reddedildi (yasak_ana_anahtar): ${credentials.host}`);
      if (ws.readyState === ws.OPEN) {
        ws.send(JSON.stringify({ type: 'error', message: 'yasak_ana_anahtar' }));
      }
      ws.close(4006, 'yasak_ana_anahtar');
      return;
    }
    if (anaAnahtarUyusmadi) {
      console.error(`SSH ana anahtar uyuşmuyor: ${credentials.host}`);
      if (ws.readyState === ws.OPEN) {
        ws.send(JSON.stringify({ type: 'error', message: 'ana_anahtar_uyusmuyor' }));
      }
      ws.close(4005, 'ana_anahtar_uyusmuyor');
      return;
    }
    console.error('SSH error:', err.message);
    if (ws.readyState === ws.OPEN) {
      ws.send(JSON.stringify({ type: 'error', message: err.message }));
    }
    ws.close();
  });

  ssh.on('close', () => {
    if (ws.readyState === ws.OPEN) {
      ws.close();
    }
  });

  ws.on('message', (msg) => {
    try {
      const parsed = JSON.parse(msg);

      if (parsed.type === 'data' && stream) {
        stream.write(Buffer.from(parsed.data, 'base64'));
      }

      if (parsed.type === 'resize' && stream) {
        stream.setWindow(parsed.rows, parsed.cols, 0, 0);
      }
    } catch {
      // Raw data fallback
      if (stream) stream.write(msg);
    }
  });

  ws.on('close', () => {
    if (stream) stream.close();
    ssh.end();
  });

  // Connect SSH
  const connectOpts = {
    host: credentials.host,
    port: credentials.port,
    username: credentials.user,
    readyTimeout: 10000,
    keepaliveInterval: 10000,
  };

  // Check if useKey points to a stored private key or use default key file
  if (credentials.useKey) {
    if (keyStore.has(credentials.useKey)) {
      const stored = keyStore.get(credentials.useKey);
      if (stored.expires > Date.now()) {
        connectOpts.privateKey = stored.key;
      } else {
        keyStore.delete(credentials.useKey);
      }
    } else if (credentials.useKey === 'default' && process.env.SSH_DEFAULT_KEY_PATH) {
      try {
        connectOpts.privateKey = readFileSync(process.env.SSH_DEFAULT_KEY_PATH, 'utf8');
      } catch (e) {
        console.error('Failed to read default SSH key:', e.message);
      }
    }
  }
  console.log('connectOpts hasPrivateKey:', !!connectOpts.privateKey, 'hasPassword:', !!connectOpts.password);
  if (credentials.password) {
    connectOpts.password = credentials.password;
  }
  // Yasak listedeki ana anahtarla, ya da jeton parmak izi taşıyorsa uyuşmayan anahtarla bağlantı
  // kurulmaz (el sıkışma kullanıcı doğrulamasından önce kesilir). İkisi de yoksa doğrulayıcı kurulmaz.
  if (YASAK_ANA_ANAHTARLAR || credentials.anaAnahtarIzi) {
    connectOpts.hostVerifier = (anahtar) => {
      const iz = anahtarIzi(anahtar);
      yasakAnaAnahtar = Boolean(YASAK_ANA_ANAHTARLAR?.has(iz));
      anaAnahtarUyusmadi = Boolean(credentials.anaAnahtarIzi) && iz !== credentials.anaAnahtarIzi;
      return !yasakAnaAnahtar && !anaAnahtarUyusmadi;
    };
  }

  if (!YASAK_HOSTLAR) {
    ssh.connect(connectOpts);
    return;
  }
  hostDenetle(connectOpts.host).then((denetim) => {
    if (ws.readyState !== ws.OPEN) return; // denetim sürerken tarayıcı kapattı
    if (denetim.hata) {
      console.error(`SSH reddedildi (${denetim.hata}): ${credentials.host}`);
      ws.send(JSON.stringify({ type: 'error', message: denetim.hata }));
      ws.close(4004, denetim.hata);
      return;
    }
    connectOpts.host = denetim.adres;
    ssh.connect(connectOpts);
  }).catch((err) => {
    // ssh.connect eşzamanlı fırlatabilir (ör. çözülemeyen özel anahtar): süreci düşürmeden kapat.
    console.error('SSH error:', err.message);
    if (ws.readyState === ws.OPEN) {
      ws.send(JSON.stringify({ type: 'error', message: err.message }));
    }
    ws.close();
  });
});

server.listen(PORT, HOST, () => {
  console.log(`SSH Service running on ${HOST}:${server.address().port}`);
  // Etkin güvenlik ayarları (ortam dosyasının doğru okunduğunu görmek için; kapalıyken satır yok).
  if (GOVDE_ANAHTARI_KAPALI) console.log('Güvenlik: GOVDE_ANAHTARI_KAPALI (yalnız useKey:default)');
  if (IZINLI_KOMUT) console.log(`Güvenlik: IZINLI_KOMUT_DESENI ${IZINLI_KOMUT.source}`);
  if (YASAK_HOSTLAR) console.log(`Güvenlik: YASAK_HOSTLAR ${YASAK_HOSTLAR.rules.join('; ')}`);
  if (YASAK_ANA_ANAHTARLAR) console.log(`Güvenlik: YASAK_ANA_ANAHTARLAR ${YASAK_ANA_ANAHTARLAR.size} parmak izi`);
});

export { app, server };
