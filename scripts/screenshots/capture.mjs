// Скриншоты Web UI для документации: headless Chrome по DevTools-протоколу, без
// зависимостей (нужны Node 22+ и Chrome). Панель открывается по имени из примеров —
// panel.example.com подменяется на адрес машины, — вход по API-токену заголовком,
// каждая страница снимается в светлой и тёмной теме: docs/img/<имя>.webp и <имя>.dark.webp
// с русским интерфейсом и docs/en/img/ с английским для английской документации.
//
//   node scripts/screenshots/capture.mjs [--out <каталог>] [--shots <файл.mjs>] [--lang ru|en] --ssh mp-ubuntu2404 [имя...]
//   MP_TOKEN=<токен> node scripts/screenshots/capture.mjs [--out <каталог>] [--shots <файл.mjs>] [--lang ru|en] <адрес> [имя...]
//
// С --out снимки складываются не в документацию, а в свой каталог: русские — в него
// самого, английские — в его подкаталог en. С --shots снимается свой список — для
// пошаговых инструкций (как он устроен, сказано под списком SHOTS).
// Без --lang снимаются оба языка за один прогон: снимок за снимком, сначала ru, потом en.
// Так в обоих одни и те же токены съёмки и одно и то же состояние — то, что оставляют
// сами снимки (вход в phpMyAdmin), появляется после страниц, где его было бы видно.
// С --ssh токены выпускаются на машине на время съёмки и потом отзываются (свой —
// и аккаунту, страницу которого снимок показывает его глазами; с MP_TOKEN такие
// снимки пропускаются), а браузер ходит к панели через ssh-туннель (SOCKS) с самой
// машины: в журнале и на страницах она видит его с 203.0.113.10 (seed.sh), а не с
// адреса площадки.
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const argv = process.argv.slice(2);
let out = null;
if (argv[0] === '--out') out = argv.splice(0, 2)[1];
let shotsFile = null;
if (argv[0] === '--shots') shotsFile = argv.splice(0, 2)[1];
let langs = ['ru', 'en'];
if (argv[0] === '--lang') langs = argv.splice(0, 2)[1]?.split(',') ?? [];
if (!langs.length || langs.some((l) => l !== 'ru' && l !== 'en')) {
  console.error('--lang: ru, en или ru,en');
  process.exit(2);
}
let alias = null;
if (argv[0] === '--ssh') alias = argv.splice(0, 2)[1];
const ip = alias ? null : argv.shift();
const only = argv;
if (out === undefined || shotsFile === undefined || alias === undefined || (!alias && (!ip || !process.env.MP_TOKEN))) {
  console.error('usage: node capture.mjs [--out <dir>] [--shots <file.mjs>] [--lang ru|en] --ssh <alias> [shot...] | MP_TOKEN=<token> node capture.mjs [--out <dir>] [--shots <file.mjs>] [--lang ru|en] <address> [shot...]');
  process.exit(2);
}
const ssh = (cmd) => execFileSync('ssh', ['-o', 'BatchMode=yes', alias, cmd], { encoding: 'utf8' });
// Токены по аккаунтам: '' — администратор, иначе логин. Выпускаются при первом
// снимке, которому нужны, и отзываются в finally в конце, что бы ни случилось.
const tokens = new Map();
const issued = [];
function tokenFor(user) {
  if (!tokens.has(user)) {
    if (!alias) tokens.set(user, user ? null : process.env.MP_TOKEN);
    else {
      const { token, record } = JSON.parse(ssh(`mp token create --name screenshots --expires 1 --json${user ? ' --user ' + user : ''}`));
      issued.push(record.id);
      tokens.set(user, token);
    }
  }
  return tokens.get(user);
}
const HOST = 'panel.example.com';
const BASE = `https://${HOST}:8443`;
const here = path.dirname(fileURLToPath(import.meta.url));
const outDir = (lang) => (out ? path.resolve(out, lang === 'en' ? 'en' : '.') : path.resolve(here, lang === 'en' ? '../../docs/en/img' : '../../docs/img'));
const CHROME = process.env.CHROME || 'google-chrome-stable';
// Окно, формат файла и темы; свой список снимков может их поменять (export const view).
const VIEW = { width: 1440, height: 900, format: 'webp', themes: ['light', 'dark'] };

// Что снимать: адрес, необязательный шаг перед снимком (функция, которая
// выполняется в странице с помощниками из helpers ниже), user — чьими глазами
// (аккаунт без прав администратора), вход без токена для экрана логина и темы,
// если не обе.
const SHOTS = [
  { name: 'login', path: '/', anonymous: true },
  // Машина для снимков живёт недолго: за час на графиках видно больше, чем за сутки.
  { name: 'dashboard', path: '/', step: async ({ click }) => click('button', '1h') },
  { name: 'sites', path: '/sites' },
  // Форма нового сайта с раскрытыми «Ещё настройки».
  {
    name: 'site-new', path: '/sites',
    step: async ({ t, click, until, type, pick }) => {
      await click('button', t('sites.newSite'));
      type(await until(() => document.querySelector('#d')), 'blog.example.org');
      pick(await until(() => document.querySelector('#u option[value="maria"]') && document.querySelector('#u')), 'maria');
      await click('button', t('sites.moreSettings'));
    }
  },
  { name: 'site', path: '/sites/example.com' },
  // Вкладка «Логи»: access-лог example.com с визитами «посетителей» из seed.sh.
  { name: 'site-logs', path: '/sites/example.com', step: async ({ t, click }) => click('button', t('site.tabLogs')), settle: 2500 },
  { name: 'php', path: '/php' },
  { name: 'stack', path: '/stack' },
  { name: 'databases', path: '/databases' },
  // Кнопка «phpMyAdmin» у базы: одноразовая ссылка панели открывает его уже с входом.
  // Тёмной темы у phpMyAdmin нет — снимок один, сайт покажет его в обеих.
  {
    name: 'phpmyadmin', path: '/databases', settle: 5000, themes: ['light'],
    step: async () => {
      const r = await fetch('/api/v1/databases/alex_wordpress/phpmyadmin', { method: 'POST' });
      if (!r.ok) throw new Error(`phpMyAdmin: ${r.status} ${await r.text()}`);
      location.href = (await r.json()).url;
    }
  },
  { name: 'mail', path: '/mail' },
  // Вкладка «Ящики»: в подписи вкладки ещё и число ящиков.
  { name: 'mail-boxes', path: '/mail', step: async ({ t, until, text }) => (await until(() => [...document.querySelectorAll('button')].find((b) => text(b).startsWith(t('mail.tabBoxes') + ' ')))).click() },
  { name: 'files', path: '/files?user=alex&path=/data/www/example.com' },
  { name: 'editor', path: '/files?user=alex&path=/data/www/example.com', step: async ({ click }) => click('button', 'wp-cron.php'), settle: 4000 },
  { name: 'ssl', path: '/ssl' },
  // Форма центра сертификации с ключами подписки: пустая, ключей в ней нет.
  { name: 'ssl-ca', path: '/ssl', step: async ({ t, click }) => click('button', t('ssl.ca')) },
  { name: 'jobs', path: '/jobs', step: async ({ until, text }) => (await until(() => [...document.querySelectorAll('tbody tr')].find((r) => text(r.children[1] ?? r) === 'site.cms'))).click() },
  // Журнал — с фильтром «входы»: так снимок не зависит от того, что успели записать в
  // журнал прошлые съёмки (их токены, консоль, phpMyAdmin).
  { name: 'audit', path: '/audit', step: async ({ t, click }) => click('button', t('audit.filterAuth')) },
  { name: 'firewall', path: '/firewall' },
  { name: 'services', path: '/services' },
  // Карточка юнита с журналом открывается под списком: Apache аккаунта alex.
  {
    name: 'service', path: '/services', settle: 3000,
    step: async ({ click, until, text, top, sleep }) => {
      await click('button', 'monopanel-apache@alex.service');
      const head = await until(() => [...document.querySelectorAll('div.font-mono.font-medium')].find((e) => text(e) === 'monopanel-apache@alex.service'));
      await sleep(800);
      top(head.closest('.card'));
    }
  },
  { name: 'backups', path: '/backups' },
  // Расписание репозитория: время по часам сервера, его пояс и что бэкапить.
  { name: 'backups-schedule', path: '/backups', step: async ({ t, click, row, until }) => click('button', t('backups.edit'), await until(() => row('sites'))) },
  // Восстановление из снимка сайта с выбором путей в самом снимке.
  {
    name: 'backups-restore', path: '/backups', settle: 2500,
    step: async ({ t, click, row, until, pick, sleep }) => {
      await click('button', t('backups.snapshots'), await until(() => row('sites')));
      await click('button', t('backups.restore'));
      pick(await until(() => document.querySelector('#rk2')), 'paths');
      // В снимке сайта путь к нему — цепочка каталогов: спускаемся до wp-content
      // (там строк немного, и окно помещается целиком) и отмечаем пару папок.
      const entries = () => [...document.querySelectorAll('[role="dialog"] .max-h-72 > div')];
      for (let i = 0; i < 9; i++) {
        const dirs = await until(() => { const l = [...document.querySelectorAll('[role="dialog"] .max-h-72 button')]; return l.length ? l : null; });
        if (dirs.some((b) => b.textContent.trim() === 'uploads/')) break;
        (dirs.find((b) => b.textContent.trim() === 'wp-content/') ?? dirs[0]).click();
        await sleep(1200);
      }
      for (const name of ['themes/', 'uploads/']) entries().find((d) => d.textContent.trim().startsWith(name))?.querySelector('input[type="checkbox"]')?.click();
    }
  },
  { name: 'users', path: '/users' },
  { name: 'valkey', path: '/users', step: async ({ click, row, until, sleep }) => { await click('button', 'valkey', await until(() => row('alex'))); await sleep(800); window.scrollTo(0, document.body.scrollHeight); }, settle: 2500 },
  { name: 'shares', path: '/users', step: async ({ t, click, row, until, sleep }) => { await click('button', t('users.sharesBtn'), await until(() => row('maria'))); await sleep(800); window.scrollTo(0, document.body.scrollHeight); }, settle: 2500 },
  // «Аккаунт» — страница пользователей глазами обычного аккаунта.
  { name: 'account', path: '/users', user: 'alex' },
  { name: 'migrate', path: '/migrate', step: async ({ click, until, type }) => { await click('button', 'FASTPANEL'); type(await until(() => document.querySelector('#f-ssh')), 'root@old.example.net'); } },
  // «Отдать аккаунт»: форма токена переноса и выданный seed.sh токен для maria (сам
  // токен показывается только при выдаче, и её снимок не делает).
  { name: 'migrate-grant', path: '/migrate', step: async ({ t, click }) => click('button', t('migrate.tabGrant')) },
  { name: 'console', path: '/console', step: async ({ click }) => click('button', 'mp site list'), settle: 4000 },
  { name: 'settings', path: '/settings' },
  // Ниже карточки «Панель»: обновление панели, webhooks, доверенные прокси, обновление стека.
  { name: 'settings-update', path: '/settings', step: async ({ t, section }) => section(t('settings.updateCard')) }
];

// Свой список снимков — --shots <файл.mjs>: модуль с export default (массив таких же
// снимков) и, если нужно, export const view = { width, height, format: 'png',
// themes: ['light'] }. Для пошаговых инструкций в нём есть ещё три вещи. Снимок без
// path продолжает страницу предыдущего, не открывая её заново, — так снимается
// цепочка шагов одного действия (имя в командной строке выбирает всю цепочку);
// silent: true — шаг без снимка. У снимка могут быть свои width и height. А шаг
// может обвести элемент рамкой со стрелкой (mark) и вернуть clip(элемент) — тогда в
// файл попадает только эта область; то, что шаг вернул в dump, печатается (отладка).
let shots = SHOTS;
if (shotsFile) {
  const mod = await import(pathToFileURL(path.resolve(shotsFile)).href);
  shots = mod.default;
  Object.assign(VIEW, mod.view);
}

// Помощники шагов: живут в странице (window.__mp), шаг получает их аргументом.
// Подписи кнопок берутся из словарей интерфейса на языке снимка — t(ключ).
function helpers(T) {
  const t = (k) => T[k] ?? k;
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  async function until(fn, ms = 15000) {
    const end = Date.now() + ms;
    for (;;) {
      const v = fn();
      if (v) return v;
      if (Date.now() > end) throw new Error('не дождался: ' + fn);
      await sleep(100);
    }
  }
  const text = (e) => e.textContent.replace(/\s+/g, ' ').trim();
  // Кнопка или другой элемент по подписи, подсказке (title) или aria-label.
  const find = (sel, label, root = document) => [...root.querySelectorAll(sel)].find((e) => text(e) === label || e.title === label || e.getAttribute('aria-label') === label);
  const click = async (sel, label, root) => (await until(() => find(sel, label, root))).click();
  // Строка таблицы, в одной из ячеек которой ровно этот текст, первая ячейка
  // начинается с него словом (имя репозитория, за которым его #id) или в первой
  // ячейке есть элемент ровно с этим текстом (домен, под которым его алиасы).
  const row = (label) =>
    [...document.querySelectorAll('tbody tr')].find(
      (r) => [...r.children].some((c) => text(c) === label) || text(r.children[0] ?? r).split(' ')[0] === label || [...(r.children[0]?.querySelectorAll('*') ?? [])].some((e) => !e.children.length && text(e) === label)
    );
  // Карточка страницы, в тексте которой есть эта строка (или совпадает регулярное выражение).
  const card = (what) => [...document.querySelectorAll('.card')].find((c) => (what instanceof RegExp ? what.test(text(c)) : text(c).includes(what)));
  // Значение поля так, как его ввёл бы человек: Svelte слушает input и change.
  function pick(el, value) {
    el.value = value;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }
  const type = pick;
  // Дождаться поля по селектору и ввести значение.
  const fill = async (sel, value) => pick(await until(() => document.querySelector(sel)), value);
  // Дождаться списка и выбрать в нём пункт по подписи, как её видит человек.
  const choose = async (sel, label) => {
    const el = await until(() => { const e = document.querySelector(sel); return e && [...e.options].some((o) => text(o) === label) ? e : null; });
    pick(el, [...el.options].find((o) => text(o) === label).value);
  };
  const top = (el, gap = 24) => window.scrollTo(0, el.getBoundingClientRect().top + window.scrollY - gap);
  // Прокрутить к карточке с таким заголовком.
  async function section(title) {
    const el = await until(() => [...document.querySelectorAll('div, span')].find((e) => e.children.length === 0 && text(e) === title));
    top(el.closest('.card') ?? el);
  }
  // Красная рамка вокруг элемента и стрелка к ней — «нажмите сюда» в инструкции.
  // arrow — с какой стороны подходит стрелка: right, left, top, bottom; false — без неё.
  // Хвост стрелки уходит вниз (у top и bottom — вправо); flip — в другую сторону.
  const RED = '#e5202e';
  function mark(el, { arrow = 'right', pad = 5, flip = false } = {}) {
    const r = el.getBoundingClientRect();
    const b = { x: r.left + window.scrollX - pad, y: r.top + window.scrollY - pad, w: r.width + 2 * pad, h: r.height + 2 * pad };
    const frame = document.createElement('div');
    frame.className = '__mp-mark';
    frame.style.cssText = `position:absolute;z-index:2147483647;pointer-events:none;box-sizing:border-box;left:${b.x}px;top:${b.y}px;width:${b.w}px;height:${b.h}px;border:3px solid ${RED};border-radius:8px`;
    document.body.append(frame);
    if (!arrow) return el;
    const tip = { right: [b.x + b.w + 5, b.y + b.h / 2], left: [b.x - 5, b.y + b.h / 2], top: [b.x + b.w / 2, b.y - 5], bottom: [b.x + b.w / 2, b.y + b.h + 5] }[arrow];
    const k = flip ? -0.5 : 0.5;
    const away = { right: [1, k], left: [-1, k], top: [k, -1], bottom: [k, 1] }[arrow];
    const n = Math.hypot(...away);
    const u = [-away[0] / n, -away[1] / n]; // от хвоста к острию
    const tail = [tip[0] - u[0] * 92, tip[1] - u[1] * 92];
    const base = [tip[0] - u[0] * 24, tip[1] - u[1] * 24];
    const side = [-u[1] * 11, u[0] * 11];
    const x0 = Math.min(tip[0], tail[0]) - 16;
    const y0 = Math.min(tip[1], tail[1]) - 16;
    const at = ([x, y]) => `${(x - x0).toFixed(1)},${(y - y0).toFixed(1)}`;
    document.body.insertAdjacentHTML(
      'beforeend',
      `<svg class="__mp-mark" xmlns="http://www.w3.org/2000/svg" width="${Math.abs(tip[0] - tail[0]) + 32}" height="${Math.abs(tip[1] - tail[1]) + 32}" style="position:absolute;z-index:2147483647;pointer-events:none;left:${x0}px;top:${y0}px">` +
        `<path d="M${at(tail)} L${at(base)}" stroke="${RED}" stroke-width="6" stroke-linecap="round"/>` +
        `<path d="M${at(tip)} L${at([base[0] + side[0], base[1] + side[1]])} L${at([base[0] - side[0], base[1] - side[1]])} Z" fill="${RED}"/></svg>`
    );
    return el;
  }
  const unmark = () => document.querySelectorAll('.__mp-mark').forEach((e) => e.remove());
  // Область снимка вокруг элементов (с полем) — шаг возвращает её: return clip(el).
  // Стрелки mark попадают в неё целиком, даже когда выходят за элементы.
  function clip(els, pad = 16) {
    const box = (e, p) => { const r = e.getBoundingClientRect(); return { l: r.left - p, t: r.top - p, r: r.right + p, b: r.bottom + p }; };
    const rs = [...[els].flat().filter(Boolean).map((e) => box(e, pad)), ...[...document.querySelectorAll('svg.__mp-mark')].map((e) => box(e, 0))];
    const x = Math.max(0, Math.min(...rs.map((r) => r.l)) + window.scrollX);
    const y = Math.max(0, Math.min(...rs.map((r) => r.t)) + window.scrollY);
    const right = Math.min(Math.max(document.documentElement.scrollWidth, window.innerWidth), Math.max(...rs.map((r) => r.r)) + window.scrollX);
    return { clip: { x, y, width: right - x, height: Math.max(...rs.map((r) => r.b)) + window.scrollY - y } };
  }
  return { t, sleep, until, text, find, click, row, card, pick, type, fill, choose, top, section, mark, unmark, clip };
}

// Словарь интерфейса на языке снимка из web/src/lib/i18n/msgs: в каждом файле
// сначала en, потом ru.
function messages(lang) {
  const dir = path.resolve(here, '../../web/src/lib/i18n/msgs');
  const out = {};
  for (const f of fs.readdirSync(dir)) {
    const src = fs.readFileSync(path.join(dir, f), 'utf8');
    const at = src.indexOf('\n  ru: {');
    for (const m of (lang === 'ru' ? src.slice(at) : src.slice(0, at)).matchAll(/'([\w.-]+)':\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")/g)) {
      out[m[1]] = (m[2] ?? m[3]).replace(/\\(.)/g, '$1');
    }
  }
  return out;
}
const helperSource = Object.fromEntries(langs.map((l) => [l, `window.__mp = (${helpers})(${JSON.stringify(messages(l))});`]));

// ── ssh-туннель, Chrome и DevTools-протокол ────────────────────────────────
// Всё, что заводится дальше (туннель, Chrome, токены), убирает finally в конце —
// и когда Chrome не запустился или снимок упал.
let tunnel = null;
let chrome = null;
let profile = null;
let ws = null;
try {
  let proxy = null;
  if (alias) {
    const port = await new Promise((resolve) => { const srv = net.createServer().listen(0, '127.0.0.1', () => { const p = srv.address().port; srv.close(() => resolve(p)); }); });
    tunnel = spawn('ssh', ['-o', 'BatchMode=yes', '-o', 'ExitOnForwardFailure=yes', '-N', '-D', `127.0.0.1:${port}`, alias], { stdio: 'ignore' });
    let failed = null;
    tunnel.on('error', (e) => (failed = e));
    for (let i = 0; ; i++) {
      const up = await new Promise((resolve) => { const c = net.connect(port, '127.0.0.1', () => { c.end(); resolve(true); }).on('error', () => resolve(false)); });
      if (up) break;
      if (failed || i > 100 || tunnel.exitCode !== null) throw new Error(`ssh-туннель не поднялся${failed ? ': ' + failed.message : ''}`);
      await new Promise((r) => setTimeout(r, 200));
    }
    proxy = `socks5://127.0.0.1:${port}`;
  }

  profile = fs.mkdtempSync(path.join(os.tmpdir(), 'mpshots-'));
  chrome = spawn(CHROME, [
    '--headless=new',
    '--remote-debugging-port=0',
    `--user-data-dir=${profile}`,
    '--ignore-certificate-errors',
    // Через туннель имя разрешает сама машина (/etc/hosts), без него — подмена здесь.
    proxy ? `--proxy-server=${proxy}` : `--host-resolver-rules=MAP ${HOST} ${ip}`,
    '--hide-scrollbars',
    '--no-first-run',
    `--window-size=${VIEW.width},${VIEW.height}`,
    'about:blank'
  ]);
  const wsUrl = await new Promise((resolve, reject) => {
    let err = '';
    chrome.stderr.on('data', (d) => {
      err += d;
      const m = err.match(/DevTools listening on (ws:\/\/\S+)/);
      if (m) resolve(m[1]);
    });
    chrome.on('error', reject);
    chrome.on('exit', (code) => reject(new Error(`chrome exited ${code}: ${err}`)));
  });

  ws = new WebSocket(wsUrl);
  await new Promise((r) => ws.addEventListener('open', r, { once: true }));
  let seq = 0;
  const pending = new Map();
  const waiters = [];
  ws.addEventListener('message', (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      msg.error ? reject(new Error(msg.error.message)) : resolve(msg.result);
    } else if (msg.method) {
      for (const w of [...waiters]) if (w.method === msg.method && w.sessionId === msg.sessionId) { waiters.splice(waiters.indexOf(w), 1); w.resolve(msg.params); }
    }
  });
  const send = (method, params = {}, sessionId) =>
    new Promise((resolve, reject) => {
      const id = ++seq;
      pending.set(id, { resolve, reject });
      ws.send(JSON.stringify({ id, method, params, sessionId }));
    });
  const once = (method, sessionId) => new Promise((resolve) => waiters.push({ method, sessionId, resolve }));
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const { userAgent } = await send('Browser.getVersion');

  // Каждый снимок — в своём контексте браузера (как окно инкогнито): заголовок
  // авторизации, тема, cookies phpMyAdmin и localStorage не протекают между снимками
  // и языками. Язык — и интерфейса панели, и Accept-Language для чужих страниц
  // (phpMyAdmin выбирает язык по нему). Снимок без path продолжает страницу
  // предыдущего того же языка и темы: она остаётся открытой, пока её продолжают.
  const pages = new Map();
  async function closePage(key) {
    const page = pages.get(key);
    if (!page) return;
    pages.delete(key);
    await send('Target.closeTarget', { targetId: page.targetId });
    await send('Target.disposeBrowserContext', { browserContextId: page.browserContextId });
  }
  async function capture(shot, lang, theme, keep) {
    const key = `${lang}/${theme}`;
    const metrics = { width: shot.width ?? VIEW.width, height: shot.height ?? VIEW.height, deviceScaleFactor: 1, mobile: false };
    if (shot.path !== undefined) {
      await closePage(key);
      const { browserContextId } = await send('Target.createBrowserContext', proxy ? { proxyServer: proxy } : {});
      const { targetId } = await send('Target.createTarget', { url: 'about:blank', browserContextId });
      const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
      pages.set(key, { browserContextId, targetId, sessionId });
      const s = (m, p) => send(m, p, sessionId);
      await s('Page.enable');
      await s('Network.enable');
      await s('Emulation.setDeviceMetricsOverride', metrics);
      await s('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: theme }, { name: 'prefers-reduced-motion', value: 'reduce' }] });
      await s('Emulation.setLocaleOverride', { locale: lang });
      await s('Network.setUserAgentOverride', { userAgent, acceptLanguage: lang });
      await s('Page.addScriptToEvaluateOnNewDocument', { source: `localStorage.setItem('lang','${lang}');localStorage.removeItem('theme');${helperSource[lang]}` });
      if (!shot.anonymous) await s('Network.setExtraHTTPHeaders', { headers: { Authorization: `Bearer ${tokenFor(shot.user ?? '')}` } });
      const loaded = once('Page.loadEventFired', sessionId);
      await s('Page.navigate', { url: BASE + shot.path });
      await loaded;
      await sleep(2500);
    }
    const page = pages.get(key);
    if (!page) throw new Error(`${shot.name}: снимок без path продолжает предыдущий, а открытой страницы нет`);
    const s = (m, p) => send(m, p, page.sessionId);
    if (shot.path === undefined) await s('Emulation.setDeviceMetricsOverride', metrics);
    let clip = null;
    if (shot.step) {
      // Шаг, который сам уводит страницу по ссылке, обрывается вместе с ней — это не ошибка.
      const r = await s('Runtime.evaluate', { expression: `(window.__mp.unmark(), (${shot.step})(window.__mp))`, awaitPromise: true, returnByValue: true }).catch((e) => {
        if (!/navigated or closed|context was destroyed/i.test(e.message)) throw e;
        return {};
      });
      if (r.exceptionDetails) console.warn(`  ${shot.name} (${lang}): шаг перед снимком не удался: ${r.exceptionDetails.exception?.description ?? r.exceptionDetails.text}`);
      else clip = r.result?.value?.clip ?? null;
      // Для отладки своего шага: то, что он вернул в dump, печатается как есть.
      if (r.result?.value?.dump !== undefined) console.log(typeof r.result.value.dump === 'string' ? r.result.value.dump : JSON.stringify(r.result.value.dump, null, 1));
      await sleep(shot.settle ?? 1500);
    }
    if (shot.silent) {
      if (!keep) await closePage(key);
      return null;
    }
    const { data } = await s('Page.captureScreenshot', {
      format: VIEW.format,
      ...(VIEW.format === 'png' ? {} : { quality: 88 }),
      ...(clip ? { clip: { ...clip, scale: 1 }, captureBeyondViewport: true } : {})
    });
    const file = path.join(outDir(lang), `${shot.name}${theme === 'dark' ? '.dark' : ''}.${VIEW.format}`);
    fs.writeFileSync(file, Buffer.from(data, 'base64'));
    if (!keep) await closePage(key);
    return file;
  }

  for (const lang of langs) fs.mkdirSync(outDir(lang), { recursive: true });
  // Имя выбирает всю цепочку: продолжение без своего начала не снять.
  let chain = 0;
  const chains = shots.map((x) => (x.path !== undefined ? ++chain : chain));
  const picked = new Set(shots.flatMap((x, i) => (only.includes(x.name) ? [chains[i]] : [])));
  const list = shots.filter((x, i) => !only.length || picked.has(chains[i]));
  for (const [i, shot] of list.entries()) {
    if (shot.user && !tokenFor(shot.user)) {
      console.warn(`${shot.name}: пропущен — нужен токен аккаунта ${shot.user}, снимайте с --ssh`);
      continue;
    }
    const keep = list[i + 1] !== undefined && list[i + 1].path === undefined;
    for (const lang of langs) {
      for (const theme of shot.themes ?? VIEW.themes) {
        const file = await capture(shot, lang, theme, keep);
        if (file) console.log(`${path.relative(process.cwd(), file)}  ${(fs.statSync(file).size / 1024).toFixed(0)} KB`);
      }
    }
  }
} finally {
  ws?.close();
  if (chrome && chrome.exitCode === null && chrome.signalCode === null) {
    const exited = new Promise((r) => chrome.once('exit', r));
    chrome.kill();
    await exited;
  }
  if (profile) fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  tunnel?.kill();
  for (const id of issued) {
    try {
      ssh(`mp token revoke ${id}`);
    } catch (e) {
      console.warn(`токен #${id} не отозван: ${e.message}`);
    }
  }
}
