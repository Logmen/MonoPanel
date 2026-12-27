// Что держит демо в рамках: контейнер запускает только кнопка, закрытое демо не оживает
// само, запуски считаются по сети посетителя. Запуск: npm test (нужна сборка страниц).
import assert from 'node:assert/strict';
import { after, before, beforeEach, test } from 'node:test';
import { createTestHarness } from 'wrangler';

const HOST = 'https://demo.monopanel.app';
let server;
let caller = 0;

before(async () => {
  server = createTestHarness({
    workers: [
      {
        config: {
          name: 'monopanel-demo-test',
          main: './test/entry.js',
          compatibility_date: '2026-09-01',
          assets: { directory: './dist', binding: 'ASSETS', run_worker_first: true },
          durable_objects: { bindings: [{ name: 'DEMO', class_name: 'DemoPanel' }] },
          migrations: [{ tag: 'v1', new_sqlite_classes: ['DemoPanel'] }],
          ratelimits: [{ name: 'STARTS', namespace_id: '1001', simple: { limit: 5, period: 60 } }]
        }
      }
    ]
  });
  await server.listen();
});
after(() => server.close());
// Каждый тест — посетитель со своим адресом: счёт запусков у них не общий.
beforeEach(() => caller++);

const ask = (path, { cookie, ip = `192.0.2.${caller}`, ...init } = {}) =>
  server.fetch(`${HOST}${path}`, { redirect: 'manual', ...init, headers: { 'CF-Connecting-IP': ip, ...(cookie ? { Cookie: cookie } : {}), ...init.headers } });
const seen = async () => (await ask('/__seen')).json();
const objects = () => server.getWorker().listDurableObjectIds('DemoPanel');
const sessionIn = (res) => /mp_demo=([^;]*)/.exec(res.headers.get('Set-Cookie') || '')?.[1];

async function open(init) {
  const res = await ask('/start', { method: 'POST', ...init });
  assert.equal(res.status, 303);
  const id = sessionIn(res);
  assert.match(id, /^[0-9a-f]{64}$/);
  return `mp_demo=${id}`;
}

test('кнопка открывает демо, и запросы сессии идут в панель', async () => {
  const { starts } = await seen();
  const cookie = await open();
  const page = await ask('/', { cookie });
  assert.match(await page.text(), /panel.*mp-demo/s);
  assert.deepEqual(await (await ask('/api/v1/system/status', { cookie })).json(), { panel: true });
  assert.equal((await seen()).starts, starts + 1);
});

test('придуманная сессия не запускает контейнер и не заводит объект', async () => {
  const before = [await seen(), await objects()];
  for (const id of ['0123456789abcdef'.repeat(2), '0123456789abcdef'.repeat(4), 'f'.repeat(64), '../start']) {
    const cookie = `mp_demo=${id}`;
    assert.equal((await ask('/api/v1/system/status', { cookie })).status, 401);
    assert.match(await (await ask('/', { cookie })).text(), /action="\/start"/);
    assert.equal((await ask('/end', { cookie })).status, 303);
  }
  assert.deepEqual([await seen(), await objects()], before);
});

test('закрытое демо не запускается снова по старой cookie', async () => {
  const cookie = await open();
  const { starts } = await seen();
  await ask('/__stop');
  assert.equal((await ask('/api/v1/system/status', { cookie })).status, 401);
  assert.deepEqual(await (await ask('/_app/version.json', { cookie })).json(), { version: 'demo-closed' });
  const page = await ask('/sites', { cookie });
  assert.equal(page.headers.get('Location'), '/?ended');
  assert.equal(sessionIn(page), '');
  assert.match(await (await ask('/?ended', { headers: { 'Accept-Language': 'ru' } })).text(), /Демо закрыто/);
  assert.deepEqual(await seen(), { starts, running: [] });
});

test('контейнер, пропавший посреди запроса, — тоже закрытое демо', async () => {
  const cookie = await open();
  const { starts } = await seen();
  const res = await ask('/dies', { cookie });
  assert.equal(res.headers.get('Location'), '/?ended');
  assert.equal((await seen()).starts, starts);
});

test('контейнер, остановившийся сразу после проверки, не запускается снова', async () => {
  const cookie = await open();
  const { starts } = await seen();
  await ask('/__last');
  const res = await ask('/', { cookie });
  await ask('/__stop');
  assert.equal(res.headers.get('Location'), '/?ended');
  assert.equal((await seen()).starts, starts);
});

test('новое демо закрывает прежнее той же вкладки', async () => {
  await ask('/__stop');
  const first = await open();
  const second = await open({ cookie: first });
  assert.deepEqual((await seen()).running, [second.split('=')[1]]);
  await ask('/end', { cookie: second });
  assert.deepEqual((await seen()).running, []);
});

test('запуски считаются по адресу IPv4 и по сети /64', async () => {
  const from = async (ip) => (await ask('/start', { method: 'POST', ip })).status;
  const network = `2001:db8:${caller}:7`;
  const inside = ['::1', '::2', ':a:b:c:d', '::ffff', ':0:0:0:9'].map((tail) => network + tail);
  for (const ip of inside) assert.equal(await from(ip), 303, ip);
  assert.equal(await from(`${network}:1:2:3:4`), 429);
  assert.equal(await from(`2001:DB8:${caller}:0007::5`), 429);
  assert.equal(await from(`2001:db8:${caller}:8::1`), 303);
  for (let i = 0; i < 5; i++) assert.equal(await from('198.51.100.7'), 303);
  assert.equal(await from('198.51.100.7'), 429);
  assert.equal(await from('198.51.100.8'), 303);
});

test('чужая страница демо не открывает', async () => {
  const { starts } = await seen();
  assert.equal((await ask('/start', { method: 'POST', headers: { 'Sec-Fetch-Site': 'cross-site' } })).headers.get('Location'), '/');
  assert.equal((await ask('/start')).headers.get('Location'), '/');
  assert.equal((await seen()).starts, starts);
  await open({ headers: { 'Sec-Fetch-Site': 'same-origin' } });
});

test('выбор языка остаётся на этом сайте', async () => {
  for (const [path, to] of [['/?lang=en', '/'], ['/sites?lang=ru', '/sites'], ['//other.example/?lang=en', '/other.example/'], ['/\\other.example/?lang=en', '/other.example/'], ['///other.example/x?lang=ru&a=1', '/other.example/x?a=1']])
    assert.equal((await ask(path)).headers.get('Location'), to, path);
});
