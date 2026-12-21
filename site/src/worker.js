// Язык сайта. Русские страницы живут по прежним адресам, английские — те же
// адреса под /en/. Кому какие показывать, решает то же правило, что у Web UI
// панели (web/src/lib/i18n/detect.ts): первый язык браузера из стран СНГ —
// русский, любой другой — английский. Выбор в переключателе запоминается в
// cookie lang и побеждает язык браузера. Ссылки переключателя ведут на чистые
// адреса (/ и /en/…), без параметров: cookie ставит скрипт страницы по клику
// (assets/site.js), а без скрипта выбор виден по Referer — переход со страницы
// одного языка на страницу другого бывает только через переключатель. Старые
// ссылки с ?lang=ru|en по-прежнему работают: запоминают выбор и переадресуют на
// чистый адрес. Поисковые роботы и клиенты без Accept-Language не
// перенаправляются: другую версию страницы они находят по hreflang. Воркер
// запускается только для страниц (run_worker_first в wrangler.jsonc) — стили,
// картинки и install.sh отдаются как статика.

const CIS = new Set(['ru', 'uk', 'be', 'kk', 'ky', 'uz', 'tg', 'tk', 'hy', 'az', 'ka', 'os', 'tt', 'ba']);
const BOT = /bot\b|bot\/|crawl|spider|slurp|facebookexternalhit|embedly|preview|lighthouse|pagespeed/i;
const YEAR = 365 * 24 * 3600;

// langOf maps a language tag to the site's language.
function langOf(tag) {
  const [primary, region] = tag.toLowerCase().split(/[-_]/);
  return CIS.has(primary) || (primary === 'ro' && region === 'md') ? 'ru' : 'en';
}

// browserLang is the site's language for the browser's preferred language,
// or null when the request names none.
export function browserLang(header) {
  const langs = (header || '')
    .split(',')
    .map((part, i) => {
      const [tag, ...params] = part.trim().split(';');
      const q = params.map((p) => p.trim()).find((p) => p.startsWith('q='));
      return { tag: tag.trim(), q: q ? Number(q.slice(2)) : 1, i };
    })
    .filter((l) => l.tag && l.tag !== '*' && l.q > 0)
    .sort((a, b) => b.q - a.q || a.i - b.i);
  return langs.length ? langOf(langs[0].tag) : null;
}

function cookieLang(header) {
  const m = /(?:^|;\s*)lang=(ru|en)(?:;|$)/.exec(header || '');
  return m ? m[1] : null;
}

// preferred is the language this visitor should see, or null to leave the
// requested page as it is.
export function preferred(request) {
  const chosen = cookieLang(request.headers.get('Cookie'));
  if (chosen) return chosen;
  if (BOT.test(request.headers.get('User-Agent') || '')) return null;
  return browserLang(request.headers.get('Accept-Language'));
}

const isEnglish = (path) => path === '/en' || path.startsWith('/en/');
const langOfPath = (path) => (isEnglish(path) ? 'en' : 'ru');
const FILE = /\.[a-z0-9]+$/i;
const remember = (lang) => `lang=${lang}; Path=/; Max-Age=${YEAR}; SameSite=Lax; Secure`;

// cameFrom is the language of the page of this site the visitor came from, or
// null: no Referer, another site, or not a page.
export function cameFrom(referer, origin) {
  if (!referer) return null;
  let from;
  try {
    from = new URL(referer);
  } catch {
    return null;
  }
  if (from.origin !== origin || FILE.test(from.pathname)) return null;
  return langOfPath(from.pathname);
}

// counterpart is the same page in the other language.
export function counterpart(path, lang) {
  if (lang === 'en') return isEnglish(path) ? path : '/en' + path;
  return isEnglish(path) ? path.slice(3) || '/' : path;
}

// Тот же адрес другому посетителю может ответить переадресацией: кешам — по какому признаку.
const VARY = 'Accept-Language, Cookie, Referer';

function redirect(location, extra = {}) {
  return new Response(null, {
    status: 302,
    headers: { Location: location, Vary: VARY, 'Cache-Control': 'private, no-store', ...extra }
  });
}

// Адрес страницы — со слешем на конце, а /index.html — это /. Слой ассетов делает те же
// переадресации, но временные (307), и поисковики запоминают оба адреса.
export function canonical(pathname) {
  if (pathname.endsWith('/index.html')) return pathname.slice(0, -'index.html'.length);
  if (!pathname.endsWith('/') && !FILE.test(pathname)) return pathname + '/';
  return pathname;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const page = !FILE.test(url.pathname);
    if (request.method === 'GET' || request.method === 'HEAD') {
      const canon = canonical(url.pathname);
      if (canon !== url.pathname) {
        // Только на существующую страницу: несуществующей и так ответит 404.
        const probe = await env.ASSETS.fetch(new Request(new URL(canon, url), { method: 'HEAD' }));
        if (probe.ok) return new Response(null, { status: 301, headers: { Location: canon + url.search, 'Cache-Control': 'public, max-age=86400' } });
      }
    }
    if (page && (request.method === 'GET' || request.method === 'HEAD')) {
      const chosen = url.searchParams.get('lang');
      if (chosen === 'ru' || chosen === 'en') {
        url.searchParams.delete('lang');
        return redirect(counterpart(url.pathname, chosen) + url.search + url.hash, { 'Set-Cookie': remember(chosen) });
      }
      // Со страницы другого языка сюда ведёт только переключатель: это выбор посетителя,
      // он важнее и прежней cookie, и языка браузера.
      const here = langOfPath(url.pathname);
      const from = cameFrom(request.headers.get('Referer'), url.origin);
      const switched = from !== null && from !== here;
      if (!switched) {
        const want = preferred(request);
        if (want && want !== here) return redirect(counterpart(url.pathname, want) + url.search);
      }
      const res = await env.ASSETS.fetch(request);
      const out = new Response(res.body, res);
      out.headers.append('Vary', VARY);
      if (switched && res.ok) out.headers.append('Set-Cookie', remember(here));
      return out;
    }
    return env.ASSETS.fetch(request);
  }
};
