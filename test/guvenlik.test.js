import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { mkdtempSync, writeFileSync, unlinkSync, rmdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import net from 'node:net';
import ssh2 from 'ssh2';
import WebSocket from 'ws';

// Güvenlik ayarları (GOVDE_ANAHTARI_KAPALI, IZINLI_KOMUT_DESENI, YASAK_HOSTLAR) ve ana anahtar
// parmak izi. Ayarlar süreç başında bir kez okunduğundan her ayar takımı için server.js ayrı bir
// sorgu dizgisiyle yeniden yüklenir (ESM önbelleği URL'e göre tutar → modül baştan değerlendirilir).
// Gerçek bağlantılar için 127.0.0.1'de ssh2 ile küçük bir sahte SSH sunucusu açılır.

const { Server: SshSunucu, utils } = ssh2;

const istemciAnahtari = utils.generateKeyPairSync('ed25519');
const anaAnahtar = utils.generateKeyPairSync('ed25519');
const istemciGenel = utils.parseKey(istemciAnahtari.public);

// OpenSSH'ın `ssh-keygen -lf` biçimi: .pub satırındaki anahtar blob'unun SHA-256'sı, base64, sonda '=' yok.
const beklenenIz = 'SHA256:' + createHash('sha256')
  .update(Buffer.from(anaAnahtar.public.split(' ')[1], 'base64'))
  .digest('base64')
  .replace(/=+$/, '');
const yanlisIz = 'SHA256:' + 'A'.repeat(43);
const baskaIz = 'SHA256:' + 'B'.repeat(43);

const dizin = mkdtempSync(join(tmpdir(), 'sshservis-test-'));
const anahtarYolu = join(dizin, 'id_ed25519');
writeFileSync(anahtarYolu, istemciAnahtari.private, { mode: 0o600 });

const calisanKomutlar = [];
let kimlikDenemesi = 0; // sahte sunucuya gelen kullanıcı doğrulama istekleri
let bekleyenKapandi = 0; // 'bekle' komutunun bağlantısı istemci tarafından kapatıldı
// 'uzun-yaz': 40 ms arayla 10 satır yazar, sonra çıkış durumu gönderir. Kanal erken kapanırsa yarim.
const uzunYaz = { yazilan: 0, tamam: false, yarim: false, baglantiKapandi: false };
const sshSunucu = new SshSunucu({ hostKeys: [anaAnahtar.private] }, (baglanti) => {
  baglanti.on('authentication', (ctx) => {
    kimlikDenemesi++;
    if (ctx.method === 'publickey' && ctx.key.data.equals(istemciGenel.getPublicSSH())) {
      if (!ctx.signature || istemciGenel.verify(ctx.blob, ctx.signature, ctx.hashAlgo) === true) return ctx.accept();
    }
    if (ctx.method === 'password' && ctx.password === 'gizli') return ctx.accept();
    ctx.reject(['publickey', 'password']);
  });
  baglanti.on('ready', () => {
    baglanti.on('session', (kabul) => {
      const oturum = kabul();
      oturum.on('exec', (kabulEt, _reddet, bilgi) => {
        calisanKomutlar.push(bilgi.command);
        if (bilgi.command === 'gec-onay') {
          // Gerçek sshd komutu başlatıp sonra onaylar: komut başladı, onay 300 ms gecikir.
          let kapandi = false;
          baglanti.once('close', () => { kapandi = true; uzunYaz.baglantiKapandi = true; });
          setTimeout(() => {
            if (kapandi) { uzunYaz.yarim = true; return; }
            uzunYazBaslat(kabulEt(), baglanti);
          }, 300);
          return;
        }
        const kanal = kabulEt();
        if (bilgi.command === 'kopar') {
          // Komut sürerken hedef bağlantıyı (temiz biçimde) kapatır; çıkış durumu gönderilmez.
          kanal.write('once\n');
          setTimeout(() => baglanti.end(), 50);
          return;
        }
        if (bilgi.command === 'sinyal') {
          kanal.write('x\n');
          kanal.exit('KILL'); // exit-signal: gerçek bir bitiş
          kanal.end();
          return;
        }
        if (bilgi.command === 'akis-deneme') {
          // Parça parça çıktı; 'ş' (c5 9f) iki ayrı pakete bölünür, çıkış kodu 3.
          kanal.write('bir\n');
          kanal.stderr.write('uyari\n');
          setTimeout(() => {
            kanal.write(Buffer.from([0x69, 0x6b, 0x69, 0x20, 0xc5]));
            kanal.write(Buffer.from([0x9f, 0x0a]));
            kanal.exit(3);
            kanal.end();
          }, 30);
          return;
        }
        if (bilgi.command === 'yavas') {
          setTimeout(() => { kanal.write('bitti\n'); kanal.exit(0); kanal.end(); }, 350);
          return;
        }
        if (bilgi.command === 'uzun-yaz') {
          uzunYazBaslat(kanal, baglanti);
          return;
        }
        if (bilgi.command === 'bekle') {
          baglanti.once('close', () => bekleyenKapandi++); // hiç bitmez
          return;
        }
        kanal.write(`calisti: ${bilgi.command}\n`);
        kanal.exit(0);
        kanal.end();
      });
      oturum.on('pty', (kabulEt) => kabulEt && kabulEt());
      oturum.on('shell', (kabulEt) => kabulEt().write('hazir\n'));
    });
  });
  baglanti.on('error', () => { /* istemci kopması */ });
});
await new Promise((r) => sshSunucu.listen(0, '127.0.0.1', r));
const sshPort = sshSunucu.address().port;

// 'uzun-yaz' davranışı: 40 ms arayla 10 satır, sonra çıkış durumu 0.
function uzunYazBaslat(kanal, baglanti) {
  // Bağlantı koparsa ssh2 sunucu tarafında kanala 'close' yaymıyor: ikisi de "kanal kapandı" sayılır.
  let kanalKapandi = false;
  kanal.on('close', () => { kanalKapandi = true; });
  kanal.on('error', () => {});
  baglanti.once('close', () => { kanalKapandi = true; uzunYaz.baglantiKapandi = true; });
  const zamanlayici = setInterval(() => {
    if (kanalKapandi) {
      clearInterval(zamanlayici);
      uzunYaz.yarim = true;
      return;
    }
    kanal.write(`satir ${++uzunYaz.yazilan}\n`);
    if (uzunYaz.yazilan === 10) {
      clearInterval(zamanlayici);
      kanal.exit(0);
      kanal.end();
      uzunYaz.tamam = true;
    }
  }, 40);
}

// Sahte SSH sunucusuna TCP vekili: gecikmeli aktarım ve hedef tarafı koparma (RST) için.
async function vekilAc(gecikmeMs = 0) {
  const durum = { kapandi: false, ciftler: [] };
  const sunucu = net.createServer((istemci) => {
    istemci.on('error', () => {});
    istemci.on('close', () => { durum.kapandi = true; });
    setTimeout(() => {
      if (istemci.destroyed) return;
      const hedef = net.connect(sshPort, '127.0.0.1');
      hedef.on('error', () => {});
      durum.ciftler.push([istemci, hedef]);
      istemci.pipe(hedef).pipe(istemci);
    }, gecikmeMs);
  });
  await new Promise((r) => sunucu.listen(0, '127.0.0.1', r));
  return {
    port: sunucu.address().port,
    durum,
    sifirla: () => durum.ciftler.forEach(([a, b]) => { a.resetAndDestroy(); b.resetAndDestroy(); }),
    kapat: () => sunucu.close(),
  };
}

// Sunucunun console.error satırlarını yakalar (server.js aynı süreçte çalışıyor).
function gunlukYakala() {
  const satirlar = [];
  const asil = console.error;
  console.error = (...a) => { satirlar.push(a.join(' ')); asil(...a); };
  return { satirlar, birak: () => { console.error = asil; } };
}

const YENI_AYARLAR = ['GOVDE_ANAHTARI_KAPALI', 'IZINLI_KOMUT_DESENI', 'YASAK_HOSTLAR', 'YASAK_ANA_ANAHTARLAR', 'AKIS_NABIZ_MS'];
const sunucular = [];
let sayac = 0;
async function sunucuAc(ayarlar) {
  for (const ad of YENI_AYARLAR) delete process.env[ad];
  Object.assign(process.env, { TOKEN_SECRET: 'test-secret', PORT: '0', SSH_DEFAULT_KEY_PATH: anahtarYolu }, ayarlar);
  const { server } = await import(`../src/server.js?ornek=${++sayac}`);
  if (!server.address()) await new Promise((r) => server.once('listening', r));
  sunucular.push(server);
  return `http://127.0.0.1:${server.address().port}`;
}

// kisitli: listede BAŞKA bir parmak izi var → sahte sunucuya bağlantı eskisi gibi çalışmalı.
const kisitli = await sunucuAc({ GOVDE_ANAHTARI_KAPALI: '1', IZINLI_KOMUT_DESENI: '^echo merhaba$', YASAK_HOSTLAR: '10.9.9.9', YASAK_ANA_ANAHTARLAR: baskaIz });
const capasiz = await sunucuAc({ IZINLI_KOMUT_DESENI: 'echo merhaba', YASAK_HOSTLAR: '127.0.0.1, ::1' });
const varsayilan = await sunucuAc({});
// anahtarYasak: sahte sunucunun kendi ana anahtarı listede (hangi IP/aktarıcıdan gelinirse gelinsin).
const anahtarYasak = await sunucuAc({ YASAK_ANA_ANAHTARLAR: ` ${baskaIz} , ${beklenenIz}` });
// akisli: akış kipi denemeleri için kısa nabız aralığı.
const akisli = await sunucuAc({ AKIS_NABIZ_MS: '100' });

async function post(base, path, body) {
  const res = await fetch(base + path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': 'test-secret' },
    body: JSON.stringify(body),
  });
  return { status: res.status, json: await res.json().catch(() => null) };
}

const yerel = { host: '127.0.0.1', port: sshPort, user: 'root' };

// WebSocket terminal bağlantısı: 'connected' gelince kapatır; kapanış kodu ve mesajları döner.
function terminal(base, token) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`${base.replace('http', 'ws')}/ws?token=${token}`);
    const mesajlar = [];
    ws.on('message', (m) => {
      const msg = JSON.parse(m.toString());
      mesajlar.push(msg);
      if (msg.type === 'status' && msg.message === 'connected') ws.close();
    });
    ws.on('close', (kod, neden) => resolve({ kod, neden: neden.toString(), mesajlar }));
    ws.on('error', reject);
  });
}

// server.js generateToken ile aynı biçim (/api/token'ın vermeyeceği jetonları denemek için).
function jetonImzala(yuk) {
  const sig = createHmac('sha256', 'test-secret').update(JSON.stringify(yuk)).digest('hex');
  return Buffer.from(JSON.stringify({ ...yuk, sig })).toString('base64url');
}

// --- GOVDE_ANAHTARI_KAPALI ---

test('GOVDE_ANAHTARI_KAPALI: privateKey\'li /api/exec 400 govde_anahtari_kapali', async () => {
  const r = await post(kisitli, '/api/exec', { ...yerel, command: 'echo merhaba', privateKey: istemciAnahtari.private });
  assert.equal(r.status, 400);
  assert.equal(r.json.error, 'govde_anahtari_kapali');
});

test('GOVDE_ANAHTARI_KAPALI: password\'lü /api/exec 400', async () => {
  const r = await post(kisitli, '/api/exec', { ...yerel, command: 'echo merhaba', password: 'gizli' });
  assert.equal(r.status, 400);
  assert.equal(r.json.error, 'govde_anahtari_kapali');
});

test('GOVDE_ANAHTARI_KAPALI: password\'lü ve privateKey\'li /api/token 400', async () => {
  for (const govde of [{ password: 'gizli' }, { privateKey: istemciAnahtari.private }, { password: 'gizli', useKey: 'default' }]) {
    const r = await post(kisitli, '/api/token', { ...yerel, ...govde });
    assert.equal(r.status, 400, JSON.stringify(govde));
    assert.equal(r.json.error, 'govde_anahtari_kapali');
  }
});

test('GOVDE_ANAHTARI_KAPALI: useKey yalnız "default" olabilir', async () => {
  const e = await post(kisitli, '/api/exec', { ...yerel, command: 'echo merhaba', useKey: 'baska' });
  assert.equal(e.status, 400);
  assert.equal(e.json.error, 'govde_anahtari_kapali');
  const t = await post(kisitli, '/api/token', { ...yerel, useKey: 'baska' });
  assert.equal(t.status, 400);
  assert.equal(t.json.error, 'govde_anahtari_kapali');
});

// --- IZINLI_KOMUT_DESENI ---

test('IZINLI_KOMUT_DESENI: desene tam uymayan komutlar 403 komut_izinli_degil, sunucuya gitmez', async () => {
  const once = calisanKomutlar.length;
  const komutlar = [
    'echo merhaba; rm -rf /',
    'echo merhaba && id',
    'echo merhaba || id',
    'echo merhaba | sh',
    'echo merhaba\nid',
    'echo merhaba\n',
    'echo merhaba\r\nid',
    'echo merhaba\u0000id',
    'id; echo merhaba',
    ' echo merhaba',
    'echo merhabaa',
    'echo',
  ];
  for (const command of komutlar) {
    const r = await post(kisitli, '/api/exec', { ...yerel, useKey: 'default', command });
    assert.equal(r.status, 403, JSON.stringify(command));
    assert.equal(r.json.error, 'komut_izinli_degil');
  }
  const dizi = await post(kisitli, '/api/exec', { ...yerel, useKey: 'default', command: ['echo merhaba'] });
  assert.equal(dizi.status, 403);
  assert.equal(calisanKomutlar.length, once);
});

test('IZINLI_KOMUT_DESENI: uyan komut çalışır; yanıtta ana anahtar parmak izi', async () => {
  const r = await post(kisitli, '/api/exec', { ...yerel, useKey: 'default', command: 'echo merhaba' });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.equal(r.json.exitCode, 0);
  assert.equal(r.json.stdout, 'calisti: echo merhaba\n');
  assert.equal(r.json.anaAnahtarIzi, beklenenIz);
});

test('IZINLI_KOMUT_DESENI: uyan komut, bağlantı kurulamazsa 502 (403 değil)', async () => {
  const r = await post(kisitli, '/api/exec', { host: '127.0.0.1', port: 1, user: 'root', useKey: 'default', command: 'echo merhaba' });
  assert.equal(r.status, 502);
});

test('IZINLI_KOMUT_DESENI çapasız verilse de komutun tamamına uygulanır', async () => {
  for (const command of ['echo merhaba; id', 'echo merhaba && id', 'id; echo merhaba', 'echo merhaba\nid']) {
    const r = await post(capasiz, '/api/exec', { host: '10.0.0.1', user: 'root', useKey: 'default', command });
    assert.equal(r.status, 403, JSON.stringify(command));
    assert.equal(r.json.error, 'komut_izinli_degil');
  }
});

test('IZINLI_KOMUT_DESENI terminal jetonunu etkilemez', async () => {
  const r = await post(kisitli, '/api/token', { ...yerel, useKey: 'default', command: 'htop; id' });
  assert.equal(r.status, 200);
  assert.ok(r.json.token);
});

// --- YASAK_HOSTLAR ---

test('YASAK_HOSTLAR: /api/exec ve /api/token 403 yasak_host', async () => {
  for (const host of ['10.9.9.9', '::ffff:10.9.9.9']) {
    const e = await post(kisitli, '/api/exec', { host, user: 'root', useKey: 'default', command: 'echo merhaba' });
    assert.equal(e.status, 403, host);
    assert.equal(e.json.error, 'yasak_host');
    const t = await post(kisitli, '/api/token', { host, user: 'root', useKey: 'default' });
    assert.equal(t.status, 403, host);
    assert.equal(t.json.error, 'yasak_host');
  }
});

test('YASAK_HOSTLAR: ad verilirse çözülen adresler denetlenir', async () => {
  const e = await post(capasiz, '/api/exec', { host: 'localhost', port: sshPort, user: 'root', useKey: 'default', command: 'echo merhaba' });
  assert.equal(e.status, 403);
  assert.equal(e.json.error, 'yasak_host');
  const t = await post(capasiz, '/api/token', { host: 'localhost', port: sshPort, user: 'root', useKey: 'default' });
  assert.equal(t.status, 403);
  assert.equal(t.json.error, 'yasak_host');
});

test('YASAK_HOSTLAR: çözülemeyen ad reddedilir (502 host_cozulemedi)', async () => {
  const e = await post(kisitli, '/api/exec', { host: 'yok.invalid', user: 'root', useKey: 'default', command: 'echo merhaba' });
  assert.equal(e.status, 502);
  assert.equal(e.json.error, 'host_cozulemedi');
  const t = await post(kisitli, '/api/token', { host: 'yok.invalid', user: 'root', useKey: 'default' });
  assert.equal(t.status, 502);
  assert.equal(t.json.error, 'host_cozulemedi');
});

test('YASAK_HOSTLAR: WebSocket bağlantısında da denetlenir', async () => {
  const token = jetonImzala({ host: '10.9.9.9', port: 22, user: 'root', password: '', exp: Date.now() + 60000, command: '', useKey: 'default' });
  const s = await terminal(kisitli, token);
  assert.equal(s.kod, 4004);
  assert.equal(s.neden, 'yasak_host');
  assert.deepEqual(s.mesajlar, [{ type: 'error', message: 'yasak_host' }]);
});

// --- Ana anahtar parmak izi ---

test('/api/token anaAnahtarIzi: uyuşmazsa terminal bağlanmaz (ana_anahtar_uyusmuyor)', async () => {
  const r = await post(kisitli, '/api/token', { ...yerel, useKey: 'default', anaAnahtarIzi: yanlisIz });
  assert.equal(r.status, 200);
  const s = await terminal(kisitli, r.json.token);
  assert.equal(s.kod, 4005);
  assert.equal(s.neden, 'ana_anahtar_uyusmuyor');
  assert.deepEqual(s.mesajlar, [{ type: 'error', message: 'ana_anahtar_uyusmuyor' }]);
});

test('/api/token anaAnahtarIzi: uyuşursa terminal bağlanır', async () => {
  const r = await post(kisitli, '/api/token', { ...yerel, useKey: 'default', anaAnahtarIzi: beklenenIz });
  assert.equal(r.status, 200);
  const yuk = JSON.parse(Buffer.from(r.json.token, 'base64url').toString());
  assert.equal(yuk.anaAnahtarIzi, beklenenIz);
  const s = await terminal(kisitli, r.json.token);
  assert.deepEqual(s.mesajlar[0], { type: 'status', message: 'connected' });
});

test('/api/token anaAnahtarIzi biçimi bozuksa 400 ana_anahtar_izi_gecersiz', async () => {
  for (const anaAnahtarIzi of ['abc', 'SHA256:kisa', beklenenIz + '=', 42, [beklenenIz], { iz: beklenenIz }]) {
    const r = await post(varsayilan, '/api/token', { ...yerel, password: 'gizli', anaAnahtarIzi });
    assert.equal(r.status, 400, JSON.stringify(anaAnahtarIzi));
    assert.equal(r.json.error, 'ana_anahtar_izi_gecersiz');
  }
});

// --- YASAK_ANA_ANAHTARLAR ---

test('YASAK_ANA_ANAHTARLAR: listedeki ana anahtara exec 403 yasak_ana_anahtar, kimlik gönderilmez, komut çalışmaz', async () => {
  const komutOnce = calisanKomutlar.length;
  const kimlikOnce = kimlikDenemesi;
  for (const govde of [{ password: 'gizli' }, { useKey: 'default' }, { privateKey: istemciAnahtari.private }]) {
    const r = await post(anahtarYasak, '/api/exec', { ...yerel, ...govde, command: 'echo merhaba' });
    assert.equal(r.status, 403, JSON.stringify(r.json));
    assert.equal(r.json.error, 'yasak_ana_anahtar');
  }
  assert.equal(calisanKomutlar.length, komutOnce);
  assert.equal(kimlikDenemesi, kimlikOnce);
});

test('YASAK_ANA_ANAHTARLAR: terminal 4006 ile kapanır, connected gelmez', async () => {
  const kimlikOnce = kimlikDenemesi;
  // Jetondaki beklenen iz uyuşsa da yasak liste önce gelir.
  for (const ek of [{}, { anaAnahtarIzi: beklenenIz }]) {
    const r = await post(anahtarYasak, '/api/token', { ...yerel, password: 'gizli', ...ek });
    assert.equal(r.status, 200);
    const s = await terminal(anahtarYasak, r.json.token);
    assert.equal(s.kod, 4006);
    assert.equal(s.neden, 'yasak_ana_anahtar');
    assert.deepEqual(s.mesajlar, [{ type: 'error', message: 'yasak_ana_anahtar' }]);
  }
  assert.equal(kimlikDenemesi, kimlikOnce);
});

// --- /ws'te gövde anahtarı denetimi (TOKEN_SECRET'la imzalanmış elde jeton ayarı atlatamaz) ---

test('GOVDE_ANAHTARI_KAPALI: /ws password ya da default dışı useKey taşıyan jetonu reddeder', async () => {
  const kimlikOnce = kimlikDenemesi;
  const temel = { host: '127.0.0.1', port: sshPort, user: 'root', exp: Date.now() + 60000, command: '' };
  for (const ek of [{ password: 'gizli', useKey: false }, { password: 'gizli', useKey: 'default' }, { password: '', useKey: 'a'.repeat(32) }, { password: '', useKey: false }]) {
    const s = await terminal(kisitli, jetonImzala({ ...temel, ...ek }));
    assert.equal(s.kod, 4007, JSON.stringify(ek));
    assert.equal(s.neden, 'govde_anahtari_kapali');
    assert.deepEqual(s.mesajlar, [{ type: 'error', message: 'govde_anahtari_kapali' }]);
  }
  assert.equal(kimlikDenemesi, kimlikOnce);
  const tamam = await terminal(kisitli, jetonImzala({ ...temel, password: '', useKey: 'default' }));
  assert.deepEqual(tamam.mesajlar[0], { type: 'status', message: 'connected' });
});

// --- /ws: host denetiminden sonra ssh.connect'in fırlattığı hata süreci düşürmez ---

test('YASAK_HOSTLAR açıkken bozuk anahtarlı terminal hatayla kapanır, süreç çökmez', { timeout: 10000 }, async () => {
  const r = await post(capasiz, '/api/token', { host: '10.0.0.1', user: 'root', privateKey: 'bozuk-anahtar' });
  assert.equal(r.status, 200);
  const s = await terminal(capasiz, r.json.token);
  assert.equal(s.mesajlar.length, 1);
  assert.equal(s.mesajlar[0].type, 'error');
  assert.match(s.mesajlar[0].message, /privateKey/);
  const saglik = await fetch(capasiz + '/api/health');
  assert.equal(saglik.status, 200);
});

// --- Akış kipi (akis:true, NDJSON) ---

async function akisExec(base, govde, secenek = {}) {
  return fetch(base + '/api/exec', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': 'test-secret' },
    body: JSON.stringify({ ...govde, akis: true }),
    ...secenek,
  });
}

async function satirlar(res) {
  const metin = await res.text();
  assert.ok(metin.endsWith('\n'), JSON.stringify(metin));
  return metin.slice(0, -1).split('\n').map((s) => JSON.parse(s));
}

function birlestir(liste, akisAdi) {
  return liste.filter((s) => s.tur === 'cikti' && s.akis === akisAdi).map((s) => s.veri).join('');
}

test('akış: başlıklar, çıktı satırları ve en sonda son satırı (çıkış kodu, parmak izi)', async () => {
  const res = await akisExec(akisli, { ...yerel, password: 'gizli', command: 'akis-deneme' });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'application/x-ndjson; charset=utf-8');
  assert.equal(res.headers.get('cache-control'), 'no-store, no-transform');
  assert.equal(res.headers.get('x-accel-buffering'), 'no');
  const liste = await satirlar(res);
  const son = liste.at(-1);
  assert.equal(son.tur, 'son');
  assert.equal(son.exitCode, 3);
  assert.equal(son.anaAnahtarIzi, beklenenIz);
  assert.equal(typeof son.durationMs, 'number');
  assert.deepEqual(Object.keys(son), ['tur', 'exitCode', 'durationMs', 'anaAnahtarIzi']);
  const ara = liste.slice(0, -1);
  assert.ok(ara.every((s) => (s.tur === 'cikti' && Object.keys(s).join() === 'tur,akis,veri') || s.tur === 'nabiz'), JSON.stringify(ara));
  assert.equal(birlestir(ara, 'stdout'), 'bir\niki ş\n'); // çok baytlı karakter parçalar arasında bölünmez
  assert.equal(birlestir(ara, 'stderr'), 'uyari\n');
});

test('akış: sessiz geçen her aralıkta nabız satırı yazılır', async () => {
  const res = await akisExec(akisli, { ...yerel, password: 'gizli', command: 'yavas' });
  const liste = await satirlar(res);
  assert.ok(liste.some((s) => s.tur === 'nabiz'), JSON.stringify(liste));
  assert.ok(liste.filter((s) => s.tur === 'nabiz').every((s) => Object.keys(s).join() === 'tur'));
  assert.equal(birlestir(liste, 'stdout'), 'bitti\n');
  assert.deepEqual({ ...liste.at(-1), durationMs: 0 }, { tur: 'son', exitCode: 0, durationMs: 0, anaAnahtarIzi: beklenenIz });
});

test('akış: yasak ana anahtar son satırda hata, komut çalışmaz', async () => {
  const komutOnce = calisanKomutlar.length;
  const kimlikOnce = kimlikDenemesi;
  const res = await akisExec(anahtarYasak, { ...yerel, password: 'gizli', command: 'echo merhaba' });
  assert.equal(res.status, 200);
  const liste = await satirlar(res);
  assert.equal(liste.length, 1, JSON.stringify(liste));
  assert.equal(liste[0].tur, 'hata');
  assert.equal(liste[0].kod, 'yasak_ana_anahtar');
  assert.equal(typeof liste[0].mesaj, 'string');
  assert.equal(calisanKomutlar.length, komutOnce);
  assert.equal(kimlikDenemesi, kimlikOnce);
});

test('akış: bağlanamazsa ssh_hatasi, süre dolarsa zaman_asimi', { timeout: 10000 }, async () => {
  const baglanamaz = await satirlar(await akisExec(akisli, { host: '127.0.0.1', port: 1, user: 'root', password: 'gizli', command: 'uptime' }));
  assert.equal(baglanamaz.at(-1).tur, 'hata');
  assert.equal(baglanamaz.at(-1).kod, 'ssh_hatasi');
  assert.match(baglanamaz.at(-1).mesaj, /ECONNREFUSED/);
  const kapanmaOnce = bekleyenKapandi;
  const sure = await satirlar(await akisExec(akisli, { ...yerel, password: 'gizli', command: 'bekle', timeoutMs: 300 }));
  assert.deepEqual(Object.keys(sure.at(-1)), ['tur', 'kod', 'mesaj']);
  assert.equal(sure.at(-1).kod, 'zaman_asimi');
  await bekleKadar(() => bekleyenKapandi > kapanmaOnce);
});

test('akış: istemci kopunca bitmeyen komutun bağlantısı timeoutMs dolunca kapanır', { timeout: 10000 }, async () => {
  const kapanmaOnce = bekleyenKapandi;
  const komutOnce = calisanKomutlar.length;
  const iptal = new AbortController();
  const baslangic = Date.now();
  // fetch başlıklar gelince döner: komut sürerken başlıklar gitmiş olmalı.
  const res = await akisExec(akisli, { ...yerel, password: 'gizli', command: 'bekle', timeoutMs: 700 }, { signal: iptal.signal });
  assert.equal(res.status, 200);
  await bekleKadar(() => calisanKomutlar.length > komutOnce); // komut uzakta başladı
  await new Promise((r) => setTimeout(r, 50)); // exec yanıtı sshservis'e ulaşsın
  iptal.abort();
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(bekleyenKapandi, kapanmaOnce, 'istemci kopunca bağlantı hemen kapatılmamalı');
  await bekleKadar(() => bekleyenKapandi > kapanmaOnce);
  assert.ok(Date.now() - baslangic >= 650, 'bağlantı timeoutMs dolmadan kapandı');
});

test('akış: istemci komut başladıktan sonra koparsa komut sonuna kadar sürer, sonra bağlantı kapanır', { timeout: 10000 }, async () => {
  Object.assign(uzunYaz, { yazilan: 0, tamam: false, yarim: false, baglantiKapandi: false });
  const iptal = new AbortController();
  const res = await akisExec(akisli, { ...yerel, password: 'gizli', command: 'uzun-yaz' }, { signal: iptal.signal });
  const okuyucu = res.body.getReader();
  let gelen = '';
  while (!gelen.includes('"tur":"cikti"')) { // komut başladı ve ilk çıktı geldi
    const { value, done } = await okuyucu.read();
    assert.equal(done, false);
    gelen += Buffer.from(value).toString();
  }
  iptal.abort();
  const kopunca = uzunYaz.yazilan;
  await bekleKadar(() => uzunYaz.tamam || uzunYaz.yarim);
  assert.equal(uzunYaz.yarim, false, 'kanal komut bitmeden kapatıldı');
  assert.equal(uzunYaz.tamam, true);
  assert.equal(uzunYaz.yazilan, 10);
  assert.ok(kopunca < 10, `kopmadan sonra da yazmalı (kopunca ${kopunca})`);
  await bekleKadar(() => uzunYaz.baglantiKapandi); // komut bitince SSH bağlantısı kapanır
});

test('akış: istemci komut başlamadan koparsa komut çalışmaz, bağlantı kapanır', { timeout: 10000 }, async () => {
  // Gecikmeli vekil: TCP bağlantısını 400 ms sonra sahte SSH sunucusuna aktarır (el sıkışma gecikir).
  const komutOnce = calisanKomutlar.length;
  const vekil = await vekilAc(400);
  const iptal = new AbortController();
  const res = await akisExec(akisli, { host: '127.0.0.1', port: vekil.port, user: 'root', password: 'gizli', command: 'erken-kopan' }, { signal: iptal.signal });
  assert.equal(res.status, 200);
  iptal.abort();
  await bekleKadar(() => vekil.durum.kapandi);
  await new Promise((r) => setTimeout(r, 600)); // vekilin gecikmesi geçsin
  assert.equal(calisanKomutlar.length, komutOnce);
  vekil.kapat();
});

test('akış: exec isteği gittikten sonra (onay gelmeden) istemci koparsa komut sonuna kadar sürer', { timeout: 10000 }, async () => {
  Object.assign(uzunYaz, { yazilan: 0, tamam: false, yarim: false, baglantiKapandi: false });
  const gunluk = gunlukYakala();
  try {
    const komutOnce = calisanKomutlar.length;
    const iptal = new AbortController();
    const res = await akisExec(akisli, { ...yerel, password: 'gizli', command: 'gec-onay' }, { signal: iptal.signal });
    assert.equal(res.status, 200);
    await bekleKadar(() => calisanKomutlar.length > komutOnce); // exec isteği sunucuya ulaştı, onay bekleniyor
    iptal.abort();
    await bekleKadar(() => uzunYaz.tamam || uzunYaz.yarim);
    assert.equal(uzunYaz.yarim, false, 'komut onay beklenirken bağlantı kapatıldı');
    assert.equal(uzunYaz.yazilan, 10);
    await bekleKadar(() => uzunYaz.baglantiKapandi);
    await bekleKadar(() => gunluk.satirlar.some((l) => l.includes('Sahipsiz komut bitti')));
    assert.deepEqual(gunluk.satirlar.filter((l) => /Akış istemcisi koptu|Sahipsiz/.test(l)), [
      'Akış istemcisi koptu; komut sonuna kadar sürecek: 127.0.0.1',
      'Sahipsiz komut bitti: 127.0.0.1 çıkış kodu 0',
    ]);
  } finally {
    gunluk.birak();
  }
});

test('akış: hedef bağlantısı komut sürerken koparsa son satır hata baglanti_koptu', { timeout: 10000 }, async () => {
  // Temiz kapanış (çıkış durumu yok)
  const temiz = await satirlar(await akisExec(akisli, { ...yerel, password: 'gizli', command: 'kopar' }));
  assert.equal(birlestir(temiz, 'stdout'), 'once\n');
  assert.deepEqual(Object.keys(temiz.at(-1)), ['tur', 'kod', 'mesaj']);
  assert.equal(temiz.at(-1).tur, 'hata');
  assert.equal(temiz.at(-1).kod, 'baglanti_koptu');
  // Bağlantı sıfırlanması (RST → soket hatası)
  Object.assign(uzunYaz, { yazilan: 0, tamam: false, yarim: false, baglantiKapandi: false });
  const vekil = await vekilAc();
  const res = await akisExec(akisli, { host: '127.0.0.1', port: vekil.port, user: 'root', password: 'gizli', command: 'uzun-yaz' });
  const okuyucu = res.body.getReader();
  let gelen = '';
  while (!gelen.includes('"tur":"cikti"')) {
    const { value } = await okuyucu.read();
    gelen += Buffer.from(value).toString();
  }
  vekil.sifirla();
  for (;;) {
    const { value, done } = await okuyucu.read();
    if (done) break;
    gelen += Buffer.from(value).toString();
  }
  const son = JSON.parse(gelen.trim().split('\n').at(-1));
  assert.equal(son.tur, 'hata');
  assert.equal(son.kod, 'baglanti_koptu');
  vekil.kapat();
});

test('akış: gerçek çıkış durumu (sıfırdan farklı ya da sinyal) son satırı verir', async () => {
  const kod3 = await satirlar(await akisExec(akisli, { ...yerel, password: 'gizli', command: 'akis-deneme' }));
  assert.equal(kod3.at(-1).tur, 'son');
  assert.equal(kod3.at(-1).exitCode, 3);
  const sinyal = await satirlar(await akisExec(akisli, { ...yerel, password: 'gizli', command: 'sinyal' }));
  assert.equal(sinyal.at(-1).tur, 'son');
  assert.equal(sinyal.at(-1).exitCode, -1);
});

test('akış: sahipsiz komutun hedef bağlantısı koparsa günlüğe tek satır yazılır', { timeout: 10000 }, async () => {
  Object.assign(uzunYaz, { yazilan: 0, tamam: false, yarim: false, baglantiKapandi: false });
  const gunluk = gunlukYakala();
  const vekil = await vekilAc();
  try {
    const iptal = new AbortController();
    const res = await akisExec(akisli, { host: '127.0.0.1', port: vekil.port, user: 'root', password: 'gizli', command: 'uzun-yaz' }, { signal: iptal.signal });
    const okuyucu = res.body.getReader();
    let gelen = '';
    while (!gelen.includes('"tur":"cikti"')) {
      const { value } = await okuyucu.read();
      gelen += Buffer.from(value).toString();
    }
    iptal.abort();
    await bekleKadar(() => gunluk.satirlar.some((l) => l.includes('komut sonuna kadar sürecek')));
    vekil.sifirla();
    await bekleKadar(() => gunluk.satirlar.some((l) => l.includes('Sahipsiz komut')));
    await new Promise((r) => setTimeout(r, 200)); // olası ikinci satır için
    assert.deepEqual(gunluk.satirlar.filter((l) => /Akış istemcisi koptu|Sahipsiz/.test(l)), [
      'Akış istemcisi koptu; komut sonuna kadar sürecek: 127.0.0.1',
      'Sahipsiz komut bitmedi (baglanti_koptu): 127.0.0.1',
    ]);
  } finally {
    gunluk.birak();
    vekil.kapat();
  }
});

test('akış: bağlantı öncesi doğrulama hataları normal HTTP yanıtı olarak döner', async () => {
  const durumlar = [
    [kisitli, { ...yerel, password: 'gizli', command: 'echo merhaba' }, 400, 'govde_anahtari_kapali'],
    [kisitli, { ...yerel, useKey: 'default', command: 'echo merhaba; id' }, 403, 'komut_izinli_degil'],
    [kisitli, { host: '10.9.9.9', user: 'root', useKey: 'default', command: 'echo merhaba' }, 403, 'yasak_host'],
    [akisli, { host: '127.0.0.1', user: 'root' }, 400, 'host, user, command required'],
    [akisli, { ...yerel, command: 'uptime' }, 400, 'password, privateKey or useKey:default required'],
  ];
  for (const [base, govde, durum, hata] of durumlar) {
    const res = await akisExec(base, govde);
    assert.equal(res.status, durum, hata);
    assert.match(res.headers.get('content-type'), /^application\/json/);
    assert.deepEqual(await res.json(), { error: hata });
  }
  const anahtarsiz = await fetch(akisli + '/api/exec', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ...yerel, command: 'uptime', akis: true }) });
  assert.equal(anahtarsiz.status, 403);
  assert.deepEqual(await anahtarsiz.json(), { error: 'Invalid API key' });
});

test('akış: yalnız akis === true açar; diğer değerlerde yanıt eskisi gibi JSON', async () => {
  for (const akis of ['true', 1, 'evet', false, null]) {
    const r = await post(akisli, '/api/exec', { ...yerel, password: 'gizli', command: 'akis-deneme', akis });
    assert.equal(r.status, 200, JSON.stringify(akis));
    assert.deepEqual(Object.keys(r.json), ['exitCode', 'stdout', 'stderr', 'durationMs', 'anaAnahtarIzi']);
    assert.equal(r.json.exitCode, 3);
  }
});

async function bekleKadar(kosul, sureMs = 3000) {
  const bitis = Date.now() + sureMs;
  while (!kosul()) {
    if (Date.now() > bitis) assert.fail('koşul zamanında gerçekleşmedi');
    await new Promise((r) => setTimeout(r, 20));
  }
}

// --- Geriye uyum: ayarlar yokken ---

test('ayarlar yokken: password/privateKey gövdesi ve her komut eskisi gibi çalışır', async () => {
  const p = await post(varsayilan, '/api/exec', { ...yerel, password: 'gizli', command: 'echo merhaba; id' });
  assert.equal(p.status, 200, JSON.stringify(p.json));
  assert.equal(p.json.stdout, 'calisti: echo merhaba; id\n');
  assert.deepEqual(Object.keys(p.json), ['exitCode', 'stdout', 'stderr', 'durationMs', 'anaAnahtarIzi']);
  assert.equal(p.json.anaAnahtarIzi, beklenenIz);
  const k = await post(varsayilan, '/api/exec', { ...yerel, privateKey: istemciAnahtari.private, command: 'uptime' });
  assert.equal(k.status, 200, JSON.stringify(k.json));
});

test('ayarlar yokken: /api/token jeton yükü eskisiyle aynı alanları taşır', async () => {
  const r = await post(varsayilan, '/api/token', { host: '10.9.9.9', user: 'root', password: 'gizli', command: 'htop; id' });
  assert.equal(r.status, 200);
  const yuk = JSON.parse(Buffer.from(r.json.token, 'base64url').toString());
  assert.deepEqual(Object.keys(yuk), ['host', 'port', 'user', 'password', 'exp', 'command', 'useKey', 'sig']);
});

test('ayarlar yokken: terminal ana anahtar denetimi olmadan bağlanır', async () => {
  const r = await post(varsayilan, '/api/token', { ...yerel, password: 'gizli' });
  const s = await terminal(varsayilan, r.json.token);
  assert.deepEqual(s.mesajlar[0], { type: 'status', message: 'connected' });
});

// --- Bozuk ayar süreci başlatmaz ---

test('bozuk ayar süreç başında hata verir', async () => {
  await assert.rejects(sunucuAc({ IZINLI_KOMUT_DESENI: '(' }), /IZINLI_KOMUT_DESENI/);
  // Desen (?:…) grubundan kaçamaz: tek başına derlenmeyen desen reddedilir.
  await assert.rejects(sunucuAc({ IZINLI_KOMUT_DESENI: 'echo merhaba)|(.*' }), /IZINLI_KOMUT_DESENI/);
  await assert.rejects(sunucuAc({ YASAK_HOSTLAR: '10.9.9.9,kl1.ornek.com' }), /YASAK_HOSTLAR/);
  await assert.rejects(sunucuAc({ YASAK_HOSTLAR: '10.9.9.0/33' }), /YASAK_HOSTLAR/);
  await assert.rejects(sunucuAc({ YASAK_ANA_ANAHTARLAR: `${beklenenIz},SHA256:kisa` }), /YASAK_ANA_ANAHTARLAR/);
  await assert.rejects(sunucuAc({ YASAK_ANA_ANAHTARLAR: 'MD5:16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48' }), /YASAK_ANA_ANAHTARLAR/);
  await assert.rejects(sunucuAc({ AKIS_NABIZ_MS: 'abc' }), /AKIS_NABIZ_MS/);
  // Node zamanlayıcısı 2^31-1 ms üstünde 1 ms'ye düşer (nabız seli): reddedilir, sınır kabul edilir.
  await assert.rejects(sunucuAc({ AKIS_NABIZ_MS: '2147483648' }), /AKIS_NABIZ_MS/);
  await sunucuAc({ AKIS_NABIZ_MS: '2147483647' });
});

after(async () => {
  for (const s of sunucular) s.close();
  sshSunucu.close();
  unlinkSync(anahtarYolu);
  rmdirSync(dizin);
});
