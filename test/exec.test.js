import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';

process.env.TOKEN_SECRET = 'test-secret';
process.env.PORT = '0'; // rastgele port
const { server } = await import('../src/server.js');
// listen belirli bir HOST'a bağlanınca bir tick sonra tamamlanır → address() hazır olana kadar bekle.
if (!server.address()) {
  await new Promise((resolve) => server.once('listening', resolve));
}
const base = `http://127.0.0.1:${server.address().port}`;

async function post(path, body, headers = {}) {
  const res = await fetch(base + path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
  return { status: res.status, json: await res.json().catch(() => null) };
}

test('x-api-key yoksa 403', async () => {
  const r = await post('/api/exec', { host: 'h', user: 'root', command: 'echo' });
  assert.equal(r.status, 403);
});

test('eksik alanda 400', async () => {
  const r = await post('/api/exec', { host: 'h' }, { 'x-api-key': 'test-secret' });
  assert.equal(r.status, 400);
});

test('yanlış (farklı uzunlukta) x-api-key 403 döner, throw etmez', async () => {
  // safeEqual guard: farklı uzunluk timingSafeEqual'ı throw ettirmemeli → temiz 403.
  const r = await post('/api/exec', { host: 'h', user: 'root', command: 'echo' }, { 'x-api-key': 'kisa' });
  assert.equal(r.status, 403);
});

after(() => server.close());
