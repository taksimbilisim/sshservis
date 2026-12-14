import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { mkdtempSync, writeFileSync, unlinkSync, rmdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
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
        const akis = kabulEt();
        akis.write(`calisti: ${bilgi.command}\n`);
        akis.exit(0);
        akis.end();
      });
      oturum.on('pty', (kabulEt) => kabulEt && kabulEt());
      oturum.on('shell', (kabulEt) => kabulEt().write('hazir\n'));
    });
  });
  baglanti.on('error', () => { /* istemci kopması */ });
});
await new Promise((r) => sshSunucu.listen(0, '127.0.0.1', r));
const sshPort = sshSunucu.address().port;

const YENI_AYARLAR = ['GOVDE_ANAHTARI_KAPALI', 'IZINLI_KOMUT_DESENI', 'YASAK_HOSTLAR', 'YASAK_ANA_ANAHTARLAR'];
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
});

after(async () => {
  for (const s of sunucular) s.close();
  sshSunucu.close();
  unlinkSync(anahtarYolu);
  rmdirSync(dizin);
});
