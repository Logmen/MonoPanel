// demo.monopanel.app — живое демо панели. Каждый посетитель по кнопке
// «Открыть демо» получает свою MonoPanel в контейнере: настоящий API и Web UI
// поверх сервера-имитации (internal/demo, образ собирает demo/Dockerfile).
// Контейнер без выхода в интернет закрывается после 5 минут без запросов и
// живёт не дольше 15 минут; следующее демо начинается с чистого листа.
import { Container } from '@cloudflare/containers';

const SESSION = 'mp_demo';
const LANG = 'mp_demo_lang';
const LIFETIME = 15 * 60; // секунд
const CLOSED = 'X-Demo-Closed'; // ответ объекта, контейнера у которого больше нет

export class DemoPanel extends Container {
  defaultPort = 8080;
  sleepAfter = '5m';
  enableInternet = false;
  opening = false;

  // Контейнер запускает только кнопка «Открыть демо» (/start), где запуски сосчитаны, и
  // только один раз за сессию. Сам Container поднимал бы остановленный контейнер заново по
  // любому запросу — и пятнадцать минут на сессию ничего бы не значили.
  async open() {
    this.opening = true;
    try {
      await this.startAndWaitForPorts();
    } catch (err) {
      await this.destroy().catch(() => {});
      throw err;
    } finally {
      this.opening = false;
    }
  }

  async startAndWaitForPorts(...args) {
    if (!this.opening && !this.container.running) throw new Error('the demo is closed');
    return super.startAndWaitForPorts(...args);
  }

  async fetch(request) {
    const closed = () => new Response(null, { status: 410, headers: { [CLOSED]: '1' } });
    if (!this.container.running) return closed();
    const res = await super.fetch(request);
    // Контейнер остановился, пока отвечал: посетителю — «демо закрыто», а не текст библиотеки.
    return this.container.running ? res : closed();
  }

  // 15 минут на сессию, даже если в ней всё время что-то делают: демо не должно
  // становиться чьим-то постоянным сервером.
  async onStart() {
    await this.schedule(LIFETIME, 'expire');
  }

  async expire() {
    await this.destroy();
  }
}

// Язык — по тому же правилу, что у Web UI и monopanel.app: языки стран СНГ —
// русский, остальные — английский; выбор по ссылке (?lang=ru|en) запоминается в
// cookie, после чего адрес снова без параметра.
const CIS = new Set(['ru', 'uk', 'be', 'kk', 'ky', 'uz', 'tg', 'tk', 'hy', 'az', 'ka', 'os', 'tt', 'ba']);

function browserLang(header) {
  const first = (header || '')
    .split(',')
    .map((part, i) => {
      const [tag, ...params] = part.trim().split(';');
      const q = params.map((p) => p.trim()).find((p) => p.startsWith('q='));
      return { tag: tag.trim().toLowerCase(), q: q ? Number(q.slice(2)) : 1, i };
    })
    .filter((l) => l.tag && l.tag !== '*' && l.q > 0)
    .sort((a, b) => b.q - a.q || a.i - b.i)[0];
  if (!first) return 'en';
  const [primary, region] = first.tag.split(/[-_]/);
  return CIS.has(primary) || (primary === 'ro' && region === 'md') ? 'ru' : 'en';
}

function cookie(request, name) {
  const m = new RegExp(`(?:^|;\\s*)${name}=([^;]*)`).exec(request.headers.get('Cookie') || '');
  return m ? m[1] : null;
}

function langOf(request, url) {
  const chosen = url.searchParams.get('lang') || cookie(request, LANG);
  return chosen === 'ru' || chosen === 'en' ? chosen : browserLang(request.headers.get('Accept-Language'));
}

// Сессия — номер объекта DemoPanel, который выдал сам Cloudflare (newUniqueId в /start).
// Придуманный номер idFromString не принимает, так что без кнопки не появится ни
// контейнера, ни объекта.
function sessionOf(request, env) {
  const id = cookie(request, SESSION);
  if (!id || !/^[0-9a-f]{64}$/.test(id)) return null;
  try {
    return env.DEMO.get(env.DEMO.idFromString(id));
  } catch {
    return null;
  }
}

// Чей это запуск: адрес IPv4 или сеть /64 — у одного посетителя с IPv6 адресов в ней сколько
// угодно, и считать их по одному значит не считать вовсе.
function visitor(ip) {
  if (!ip || !ip.includes(':')) return ip || 'unknown';
  const [head, tail] = ip.toLowerCase().split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const zeros = tail === undefined ? 0 : Math.max(0, 8 - left.length - right.length);
  const groups = [...left, ...Array(zeros).fill('0'), ...right].slice(0, 4);
  return `${groups.map((g) => g.replace(/^0+(?=.)/, '')).join(':')}::/64`;
}

const set = (name, value, maxAge) => `${name}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;

// Панель внутри демо — копия интерфейса, а не страницы сайта: поисковикам она не нужна.
const NOINDEX = 'noindex, nofollow';

function redirect(location, cookies = []) {
  const headers = new Headers({ Location: location, 'Cache-Control': 'no-store' });
  for (const c of cookies) headers.append('Set-Cookie', c);
  return new Response(null, { status: 303, headers });
}

const NOTICES = {
  busy: {
    ru: 'Сейчас демо открыто у слишком многих посетителей. Попробуйте через пару минут.',
    en: 'Too many visitors have the demo open right now. Please try again in a couple of minutes.'
  },
  often: {
    ru: 'С этого адреса демо открывали слишком часто. Подождите минуту.',
    en: 'The demo has been started from this address too often. Please wait a minute.'
  },
  ended: {
    ru: 'Демо закрыто. Можно открыть новое — оно начнётся с чистого листа.',
    en: 'The demo is closed. You can open a new one; it starts from scratch.'
  }
};

// Страница с кнопкой — статическая (pages/<язык>.html), сюда только дописывается
// сообщение, если оно есть.
async function landing(request, env, url, notice, status = 200) {
  const lang = langOf(request, url);
  const page = await env.ASSETS.fetch(new Request(new URL(`/${lang}.html`, url), { method: 'GET' }));
  let res = new Response(page.body, { status, headers: page.headers });
  res.headers.set('Cache-Control', 'no-store');
  res.headers.set('Vary', 'Accept-Language, Cookie');
  // В поиске у демо один адрес — страница с кнопкой на /. Та же страница с сообщением
  // или на любом другом адресе (ссылка вглубь панели без сессии) в индекс не идёт.
  if (notice || status !== 200 || url.pathname !== '/') res.headers.set('X-Robots-Tag', NOINDEX);
  if (notice) {
    res = new HTMLRewriter()
      .on('#notice', {
        element(el) {
          el.removeAttribute('hidden');
          el.setInnerContent(NOTICES[notice][lang]);
        }
      })
      .transform(res);
  }
  return res;
}

// Плашка поверх панели. CSP панели разрешает только свои скрипты, поэтому
// «скрыть» сделано флажком и CSS, без JavaScript.
function banner(lang) {
  const t = {
    ru: ['Это демо: действия выполняет сервер-имитация, а не настоящий сервер. Оно закроется через 15 минут после запуска или через 5 минут после того, как вы закроете вкладку.', 'Вход, если выйдете', 'Завершить демо', 'Скрыть'],
    en: ['This is a demo: a pretend server carries out the actions, not a real one. It closes 15 minutes after it started, or 5 minutes after you close the tab.', 'Sign-in if you sign out', 'End the demo', 'Hide']
  }[lang];
  return `<input type="checkbox" id="mp-demo-hide" hidden>
<div id="mp-demo" role="note" style="position:fixed;z-index:2147483000;left:50%;bottom:14px;transform:translateX(-50%);width:max-content;max-width:calc(100% - 24px);display:flex;flex-wrap:wrap;gap:6px 14px;align-items:center;padding:9px 12px 9px 14px;border:1px solid rgba(55,201,224,.45);background:rgba(7,17,28,.94);color:#d6e9f5;font:13px/1.4 system-ui,-apple-system,'Segoe UI',sans-serif;box-shadow:0 8px 28px rgba(0,0,0,.4)">
<span>${t[0]} ${t[1]}: <b>demo</b> / <b>monopanel-demo</b></span>
<a href="/end" style="color:#37c9e0;font-weight:600;white-space:nowrap">${t[2]}</a>
<a href="https://monopanel.app/" style="color:#37c9e0;white-space:nowrap">monopanel.app</a>
<label for="mp-demo-hide" title="${t[3]}" aria-label="${t[3]}" style="cursor:pointer;padding:0 4px;color:#8fb3c9;font-size:16px;line-height:1">×</label>
</div>
<style>#mp-demo-hide:checked + #mp-demo { display: none !important; }</style>`;
}

async function close(session) {
  try {
    await session.destroy();
  } catch (err) {
    console.error('demo end', err);
  }
}

// Запросы, за которыми контейнера нет: сессии не было вовсе или её демо закрылось (ended).
function outside(request, env, url, ended) {
  const page = request.method === 'GET' && !/\.[a-z0-9]+$/i.test(url.pathname) && !url.pathname.startsWith('/api/');
  // Вкладка с панелью, пережившая свою сессию, продолжает раз в минуту спрашивать версию
  // интерфейса (pollInterval в web/svelte.config.js). Файла без контейнера нет, и каждая
  // такая вкладка давала 404 в минуту, пока её не закроют. Ответ с другой версией
  // останавливает опрос, а следующий переход в панели становится обычной загрузкой
  // страницы — посетитель попадает на страницу с кнопкой.
  if (url.pathname === '/_app/version.json' && (request.method === 'GET' || request.method === 'HEAD')) {
    return Response.json({ version: 'demo-closed' }, { headers: { 'Cache-Control': 'no-store', 'X-Robots-Tag': NOINDEX } });
  }
  // Сессию забывает страница, а не первый же фоновый запрос вкладки: иначе посетитель
  // увидел бы кнопку без объяснения, куда делась панель.
  if (page && ended) return redirect('/?ended', [set(SESSION, '', 0)]);
  if (page) {
    // Выбор языка запоминается в cookie, а адрес остаётся без параметра — как на
    // monopanel.app: у страницы с кнопкой один адрес на оба языка. Косая черта в начале —
    // ровно одна: две браузер прочёл бы как адрес другого сайта.
    const chosen = url.searchParams.get('lang');
    if (chosen === 'ru' || chosen === 'en') {
      url.searchParams.delete('lang');
      return redirect(`/${url.pathname.replace(/^[/\\]+/, '')}${url.search}`, [set(LANG, chosen, 365 * 86400)]);
    }
    const notice = url.searchParams.has('ended') ? 'ended' : url.searchParams.has('busy') ? 'busy' : null;
    return landing(request, env, url, notice);
  }
  // Стили и шрифты страницы с кнопкой; API без сессии — нечего открывать.
  return url.pathname.startsWith('/api/') ? new Response('no demo session', { status: 401 }) : env.ASSETS.fetch(request);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const session = sessionOf(request, env);

    if (url.pathname === '/start') {
      // Кнопка стоит на этой же странице: чужой сайт не открывает демо руками своих
      // посетителей. Браузер без этого заголовка пропускаем — запуски и так сосчитаны.
      if (request.method !== 'POST' || request.headers.get('Sec-Fetch-Site') === 'cross-site') return redirect('/');
      const { success } = await env.STARTS.limit({ key: visitor(request.headers.get('CF-Connecting-IP')) });
      if (!success) return landing(request, env, url, 'often', 429);
      // Новое демо — вместо прежнего, а не рядом с ним: мест на всех посетителей немного.
      if (session) await close(session);
      const id = env.DEMO.newUniqueId();
      try {
        await env.DEMO.get(id).open();
      } catch (err) {
        console.error('demo start', err);
        return landing(request, env, url, 'busy', 503);
      }
      return redirect('/', [set(SESSION, id.toString(), LIFETIME), set(LANG, langOf(request, url), 365 * 86400)]);
    }

    if (url.pathname === '/end') {
      if (session) await close(session);
      return redirect('/?ended', [set(SESSION, '', 0)]);
    }

    if (!session) return outside(request, env, url, false);

    let res;
    try {
      res = await session.fetch(request);
    } catch (err) {
      console.error('demo fetch', err);
      return redirect('/?busy', [set(SESSION, '', 0)]);
    }
    if (res.headers.has(CLOSED)) return outside(request, env, url, true);
    if ((res.headers.get('Content-Type') || '').startsWith('text/html')) {
      const lang = langOf(request, url);
      res = new HTMLRewriter()
        .on('body', {
          element(el) {
            el.append(banner(lang), { html: true });
          }
        })
        .transform(res);
      res = new Response(res.body, res);
      res.headers.set('X-Robots-Tag', NOINDEX);
    }
    return res;
  }
};
