// Сборка сайта в dist/: public/ копируется как есть, документация собирается из README и
// docs/ репозитория в оформлении панели, иконки берутся из Icon.svelte панели. Два языка:
// русская документация (README.md, docs/*.md) — по адресам /docs/…, английская
// (README.en.md, docs/en/*.md) — /en/docs/…; кому какую показывать, решает src/worker.js.
// Отсюда же: версия и дата релиза, блоки главной из content/home.mjs, структурированные
// данные, sitemap.xml, llms.txt и llms-full.txt, проверки заголовков и описаний.
import { execFileSync } from 'node:child_process';
// Cloudflare запускает сборку сам (npm run build) перед wrangler deploy.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Marked } from 'marked';
import { HOME } from './content/home.mjs';

const SITE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(SITE, '..');
const OUT = path.join(SITE, 'dist');
const REPO = 'https://github.com/Logmen/MonoPanel';
// Основной адрес сайта: canonical, og:url и sitemap указывают сюда, а не на workers.dev.
const ORIGIN = 'https://monopanel.app';

// Языки: откуда берётся документация, где она живёт на сайте, слова оформления.
const LANGS = {
  ru: {
    prefix: '',
    readme: 'README.md',
    docs: 'docs',
    og: 'ru_RU',
    groups: [['start', 'Начало'], ['guide', 'Руководство'], ['inside', 'Устройство'], ['more', 'Ещё']],
    // Разделы README по заголовку второго уровня; null — раздел, который на сайте заменяют меню и подвал.
    sections: {
      'Установка': ['install', 'Установка', 'Установка одной командой или из пакетов .deb и .rpm: что нужно серверу и откуда панель берёт обновления.'],
      'Быстрый старт': ['quickstart', 'Быстрый старт', 'От mp setup до сайта с базой, почты, бэкапов и переезда с другого сервера — по шагам, командами mp.'],
      'Что умеет': ['features', 'Возможности', 'Что умеет панель по областям: сайты, PHP, базы, TLS, почта, бэкапы, файлы, firewall, переезд, обновления — с командами mp.'],
      'Обновление панели': ['update', 'Обновление', 'Как обновляется панель: релизы с подписью ed25519, установка отдельным юнитом и откат на прежний бинарник, если новая версия не отвечает.'],
      'Переезд': ['migrate', 'Переезд', 'Переезд аккаунта целиком с другой MonoPanel, BitrixVM или FASTPANEL: команды, что приедет и что сделать после переноса.'],
      'Как устроено': ['how', 'Как устроено', 'Как устроена панель: один бинарник в четырёх ролях, состояние в SQLite и конвейер применения конфигов с проверкой и откатом.'],
      'Стек': ['stack', 'Стек', 'Из чего собрана панель: Go, chi и huma, SQLite, Svelte и SvelteKit, Bubble Tea, lego и nfpm.'],
      'Разработка': ['development', 'Разработка', 'Разработка панели: сборка, тесты с фейковым агентом, e2e на живой панели, CI и структура репозитория.'],
      'Документация': null,
      'Безопасность': null,
      'Лицензия': null
    },
    nav: { architecture: 'Архитектура', platforms: 'Платформы', 'web-stack': 'Веб-стек', 'cli-api': 'CLI, TUI и API', roadmap: 'Дорожная карта', mail: 'Почта', migration: 'Перенос между панелями', testbed: 'Тестовая площадка', 'web-ui': 'Web UI', 'shared-folders': 'Общие папки' },
    // Описания страниц docs/ для поисковиков и карточек обзора — предложениями, а не списком слов.
    docDesc: {
      '01-architecture.md': 'Как устроена MonoPanel: один бинарник в ролях api, agent и helper, состояние в SQLite, применение конфигов с проверкой и откатом, безопасность и обновления.',
      '02-platform-matrix.md': 'Поддерживаемые ОС и источники пакетов: nginx.org, Sury и Remi для PHP 5.6–8.5, MySQL и Percona 8.4, SELinux в enforcing, firewall, Valkey на аккаунт.',
      '03-web-stack.md': 'Веб-стек панели: режимы nginx + php-fpm и nginx + Apache, файлы и права, шаблоны конфигов, пул php-fpm на сайт, TLS через lego, логи и установка CMS.',
      '04-cli-tui-api.md': 'Команды mp, меню в терминале и REST API с OpenAPI 3.1: как они связаны, какие есть эндпоинты и как подключить биллинг.',
      '05-roadmap.md': 'Журнал разработки MonoPanel по этапам и датам: что сделано и проверено, что осталось, матрица ОС и риски.',
      '06-mail.md': 'Почтовый сервер MonoPanel: postfix, dovecot и opendkim, путь письма, порты и TLS, нужные DNS-записи, домены «только отправка» и вебпочта Roundcube.',
      '07-migration.md': 'Переезд аккаунта на MonoPanel: с другой MonoPanel по токену, с BitrixVM и FASTPANEL по ssh — что переносится, как идут файлы и пароли, порядок с DNS.',
      '08-testbed.md': 'Тестовая площадка на Proxmox: по машине на каждую из одиннадцати ОС, прогон установки, e2e, CMS и переездов перед релизом и что она нашла.',
      '09-web-ui.md': 'Веб-интерфейс MonoPanel по страницам со скриншотами: дашборд, сайты, PHP, базы, почта, файлы, задачи, firewall, бэкапы, пользователи и настройки.',
      '10-shared-folders.md': 'Как дать подрядчику доступ по SFTP к одной папке сайта: общая папка вместо смены домашнего каталога — пошагово, права на файлы и чего не делать.'
    },
    // Абзацы вступления README, которые не нужны на обзоре: значки, язык, состояние.
    introSkip: /^\[!\[|^\[English\]|^Состояние:/,
    t: {
      menu: [['#features', 'Возможности'], ['#how', 'Как устроено'], ['#os', 'Где работает'], ['#faq', HOME.ru.menu]],
      docs: 'Документация', skip: 'К содержимому', home: 'MonoPanel — на главную', sections: 'Разделы',
      theme: 'Тема', system: ['Как в системе', 'Тема как в системе'], light: ['Светлая', 'Светлая тема'], dark: ['Тёмная', 'Тёмная тема'],
      lang: 'Язык', links: 'Ссылки', releases: 'Релизы', security: 'Безопасность',
      copy: 'Скопировать', done: 'сделано', todo: 'не сделано',
      overview: 'Обзор', section: 'Раздел', onPage: 'На странице', prev: 'Назад', next: 'Дальше', neighbours: 'Соседние страницы',
      source: 'Исходник страницы на GitHub', suffix: 'документация MonoPanel',
      docsTitle: 'Документация MonoPanel', docsDesc: 'Установка, возможности, веб-стек, почта, переезд, CLI и API панели MonoPanel.',
      heroAlt: 'Дашборд панели',
      cardAlt: 'MonoPanel — панель управления веб-сервером и хостингом: знак, название и дашборд панели',
      released: 'релиз', months: ['января', 'февраля', 'марта', 'апреля', 'мая', 'июня', 'июля', 'августа', 'сентября', 'октября', 'ноября', 'декабря']
    }
  },
  en: {
    prefix: '/en',
    readme: 'README.en.md',
    docs: 'docs/en',
    og: 'en_US',
    groups: [['start', 'Getting started'], ['guide', 'Guides'], ['inside', 'Internals'], ['more', 'More']],
    sections: {
      'Install': ['install', 'Install', 'Install with one command or from .deb and .rpm packages: what the server needs and where the panel takes updates from.'],
      'Quick start': ['quickstart', 'Quick start', 'From mp setup to a site with a database, mail, backups and a move from another server — step by step, with mp commands.'],
      'What it does': ['features', 'Features', 'What the panel does, area by area: sites, PHP, databases, TLS, mail, backups, files, firewall, migration, updates — with the mp commands.'],
      'Releases and updates': ['update', 'Updates', 'How the panel updates itself: ed25519-signed releases, installation from a separate unit and a rollback to the previous binary if the new one does not answer.'],
      'Moving in': ['migrate', 'Moving in', 'Moving a whole account in from another MonoPanel, BitrixVM or FASTPANEL: the commands, what arrives and what to do after the move.'],
      'How it works': ['how', 'How it works', 'How the panel is built: one binary in four roles, state in SQLite and a config pipeline with validation and rollback.'],
      'Stack': ['stack', 'Stack', 'What the panel is built from: Go, chi and huma, SQLite, Svelte and SvelteKit, Bubble Tea, lego and nfpm.'],
      'Development': ['development', 'Development', 'Developing the panel: builds, tests with a fake agent, e2e against a live panel, CI and the repository layout.'],
      'Documentation': null,
      'Security': null,
      'License': null
    },
    nav: { architecture: 'Architecture', platforms: 'Platforms', 'web-stack': 'Web stack', 'cli-api': 'CLI, TUI and API', roadmap: 'Roadmap', mail: 'Mail', migration: 'Panel-to-panel migration', testbed: 'Testbed', 'web-ui': 'Web UI', 'shared-folders': 'Shared folders' },
    docDesc: {
      '01-architecture.md': 'How MonoPanel is built: one binary in the api, agent and helper roles, state in SQLite, a config pipeline with validation and rollback, security and updates.',
      '02-platform-matrix.md': 'Supported OSes and package sources: nginx.org, Sury and Remi for PHP 5.6–8.5, MySQL and Percona 8.4, SELinux enforcing, firewall, Valkey per account.',
      '03-web-stack.md': 'The web stack: nginx + php-fpm and nginx + Apache modes, files and permissions, config templates, a php-fpm pool per site, TLS via lego, logs and CMS installs.',
      '04-cli-tui-api.md': 'The mp commands, the terminal menu and the REST API with OpenAPI 3.1: how they fit together, which endpoints exist and how to wire up billing.',
      '05-roadmap.md': 'The MonoPanel development log by stage and date: what is done and verified, what remains, the OS matrix and the risks.',
      '06-mail.md': 'The MonoPanel mail server: postfix, dovecot and opendkim, the path of a message, ports and TLS, the DNS records, send-only domains and Roundcube webmail.',
      '07-migration.md': 'Moving an account to MonoPanel: from another MonoPanel by token, from BitrixVM and FASTPANEL over ssh — what moves, how files and passwords travel, DNS order.',
      '08-testbed.md': 'The Proxmox testbed: a machine for each of the eleven OSes, install, e2e, CMS and migration runs before a release, and what it found.',
      '09-web-ui.md': 'The MonoPanel web UI page by page with screenshots: dashboard, sites, PHP, databases, mail, files, jobs, firewall, backups, users and settings.',
      '10-shared-folders.md': 'How to give a contractor SFTP access to one folder of a site: a shared folder instead of a changed home — step by step, file permissions and what not to do.'
    },
    introSkip: /^\[!\[|^English ·|^Status:/,
    t: {
      menu: [['#features', 'Features'], ['#how', 'How it works'], ['#os', 'Where it runs'], ['#faq', HOME.en.menu]],
      docs: 'Documentation', skip: 'Skip to content', home: 'MonoPanel — home', sections: 'Sections',
      theme: 'Theme', system: ['System', 'System theme'], light: ['Light', 'Light theme'], dark: ['Dark', 'Dark theme'],
      lang: 'Language', links: 'Links', releases: 'Releases', security: 'Security',
      copy: 'Copy', done: 'done', todo: 'not done',
      overview: 'Overview', section: 'Section', onPage: 'On this page', prev: 'Previous', next: 'Next', neighbours: 'Neighbouring pages',
      source: 'Page source on GitHub', suffix: 'MonoPanel documentation',
      docsTitle: 'MonoPanel documentation', docsDesc: 'Installation, features, web stack, mail, moving in, CLI and API of the MonoPanel control panel.',
      heroAlt: 'The panel dashboard',
      cardAlt: 'MonoPanel, a web hosting control panel for Linux servers: the mark, the name and the panel dashboard',
      released: 'released', months: ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December']
    }
  }
};

// Иконка и группа меню у раздела README и файла docs/ — одни на оба языка. Файл docs/ без
// записи здесь всё равно попадёт на сайт, в группу «Ещё».
const META = {
  install: ['download', 'start'], quickstart: ['play', 'start'], features: ['tasks', 'start'], update: ['refresh', 'start'],
  migrate: ['users', 'guide'], how: ['cpu', 'inside'], stack: ['code', 'inside'], development: ['pencil', 'inside'],
  architecture: ['settings', 'inside'], platforms: ['box', 'guide'], 'web-stack': ['globe', 'guide'], 'cli-api': ['terminal', 'guide'],
  roadmap: ['clock', 'inside'], mail: ['mail', 'guide'], migration: ['file', 'inside'], testbed: ['check', 'inside'], 'web-ui': ['monitor', 'start'], 'shared-folders': ['users', 'guide']
};
const DOC_SLUGS = {
  '01-architecture.md': 'architecture', '02-platform-matrix.md': 'platforms', '03-web-stack.md': 'web-stack', '04-cli-tui-api.md': 'cli-api',
  '05-roadmap.md': 'roadmap', '06-mail.md': 'mail', '07-migration.md': 'migration', '08-testbed.md': 'testbed', '09-web-ui.md': 'web-ui', '10-shared-folders.md': 'shared-folders'
};
// Порядок внутри групп; чего нет в списке — следом, в порядке исходников.
const ORDER = ['install', 'quickstart', 'web-ui', 'features', 'update', 'web-stack', 'mail', 'shared-folders', 'migrate', 'cli-api', 'platforms', 'how', 'architecture', 'migration', 'stack', 'roadmap', 'testbed', 'development'];

const read = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
// Знак MonoPanel: квадрат 32px со срезанными углами и «MP» — тот же рисунок, что в public/favicon.svg
// и в панели (web/src/lib/components/LogoMark.svelte). Сменился знак — поменять во всех трёх местах.
const MARK = '<svg class="logo-mark" viewBox="0 0 32 32" aria-hidden="true"><path class="lm-bg" d="M0 0H23L32 9V32H9L0 23Z"/><path class="lm-fg" fill-rule="evenodd" d="M5.59 11.89H8.81L11.13 18.62L13.42 11.89H16.45V21.31H14.4V14.35H14.36L11.98 21.31H10.17L7.72 14.35H7.66V21.31H5.59ZM18.91 11.89H22.68Q24.06 11.89 24.87 12.08Q25.67 12.27 26.04 12.74Q26.41 13.21 26.41 14.06V15.84Q26.41 16.77 26.01 17.29Q25.61 17.81 24.75 18.03Q23.89 18.25 22.42 18.25H21.18V21.31H18.91ZM22.61 16.69Q23.5 16.69 23.86 16.48Q24.22 16.27 24.22 15.77V14.26Q24.22 13.79 23.87 13.65Q23.54 13.5 22.58 13.5H21.18V16.69Z"/></svg>';
const icon = (name, cls = 'ic') => `<svg class="${cls}" aria-hidden="true"><use href="/assets/icons.svg#i-${name}"/></svg>`;
const plain = (tokens = []) => tokens.map((t) => (t.tokens ? plain(t.tokens) : (t.text ?? ''))).join('');
const warnings = [];

// ── Даты правок для карты сайта ─────────────────────────────────────────────
// Workers Builds клонирует репозиторий без истории; она дотягивается без содержимого
// файлов (несколько мегабайт), иначе у всех страниц стояла бы дата последней выкладки.
const git = (...args) => execFileSync('git', args, { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
let history = false;
try {
  if (git('rev-parse', '--is-shallow-repository') === 'true') git('fetch', '--quiet', '--filter=blob:none', '--unshallow');
  history = git('rev-list', '--count', 'HEAD') !== '1';
} catch {
  history = false;
}
if (!history) warnings.push('git: истории нет, карта сайта без lastmod');
const modified = new Map();
function lastmod(file) {
  if (!history) return '';
  if (!modified.has(file)) modified.set(file, git('log', '-1', '--format=%cI', '--', file));
  return modified.get(file);
}

// Самая поздняя из дат (у главной их несколько: страница, её тексты, релиз).
const latest = (...dates) => dates.filter(Boolean).sort((a, b) => Date.parse(a) - Date.parse(b)).pop() ?? '';

// ── Версия и дата релиза ────────────────────────────────────────────────────
// Версия — из строки «Status» README, дата — из заголовка дорожной карты вида
// «… (0.9.16, 2026-12-06)»; нет такого заголовка — дата тега. Они попадают на главную,
// в её структурированные данные и в llms.txt, так что сайт не расходится с репозиторием.
function findRelease() {
  const version = /^Status: \*\*([0-9]+(?:\.[0-9]+)+)\*\*/m.exec(read('README.en.md'))?.[1];
  if (!version) {
    warnings.push('README.en.md: нет строки «Status: **версия**» — главная и llms.txt без версии');
    return null;
  }
  const heading = new RegExp(`^#+ .*\\(${version.replace(/\./g, '\\.')}, (\\d{4}-\\d{2}-\\d{2})\\)\\s*$`, 'm');
  let date = ['docs/en/05-roadmap.md', 'docs/05-roadmap.md'].map((f) => (fs.existsSync(path.join(ROOT, f)) ? heading.exec(read(f))?.[1] : null)).find(Boolean) ?? null;
  if (!date) {
    try {
      date = git('log', '-1', '--format=%cs', `v${version}`) || null;
    } catch {
      date = null;
    }
  }
  if (!date) warnings.push(`версия ${version}: даты нет ни в дорожной карте, ни у тега — главная без даты релиза`);
  return { version, date, notes: `${REPO}/releases/tag/v${version}` };
}
const RELEASE = findRelease();
// «6 декабря 2026» / «6 December 2026»: названия месяцев свои, чтобы не зависеть от ICU сборщика.
const longDate = (iso, L) => {
  const [y, m, d] = iso.split('-').map(Number);
  return `${d} ${L.t.months[m - 1]} ${y}`;
};

// Якоря как у GitHub: ссылки вида 07-migration.md#6-чужие-панели… из markdown
// должны вести в то же место и на сайте.
function slugger() {
  const seen = new Map();
  return (text) => {
    const base = text.toLowerCase().replace(/[^\p{L}\p{M}\p{N}\p{Pc}\- ]/gu, '').replace(/ /g, '-');
    let slug = base;
    while (seen.has(slug)) {
      const n = seen.get(base) + 1;
      seen.set(base, n);
      slug = `${base}-${n}`;
    }
    seen.set(slug, 0);
    return slug;
  };
}

const TRANSLIT = { а: 'a', б: 'b', в: 'v', г: 'g', д: 'd', е: 'e', ё: 'e', ж: 'zh', з: 'z', и: 'i', й: 'y', к: 'k', л: 'l', м: 'm', н: 'n', о: 'o', п: 'p', р: 'r', с: 's', т: 't', у: 'u', ф: 'f', х: 'h', ц: 'c', ч: 'ch', ш: 'sh', щ: 'sch', ы: 'y', э: 'e', ю: 'yu', я: 'ya' };
const urlSlug = (s) => [...s.toLowerCase()].map((c) => TRANSLIT[c] ?? c).join('').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');

const lexer = new Marked({ gfm: true });
function lex(file) {
  const tokens = lexer.lexer(read(file));
  const slug = slugger();
  for (const t of tokens) {
    if (t.type !== 'heading') continue;
    t.plain = plain(t.tokens).trim();
    t.id = slug(t.plain);
  }
  return tokens;
}

// ── Страницы одного языка ───────────────────────────────────────────────────
function collect(lang) {
  const L = LANGS[lang];
  const pages = [];
  const readme = lex(L.readme);
  const intro = [];
  let section = null;
  for (const t of readme) {
    if (t.type === 'heading' && t.depth === 2) {
      const conf = L.sections[t.plain];
      const [slug, nav, desc] = conf ?? [urlSlug(t.plain), t.plain, ''];
      section = { slug, nav, desc, title: t.plain, head: t, source: L.readme, shift: 1, tokens: [] };
      if (conf !== null) pages.push(section);
      continue;
    }
    (section ? section.tokens : intro).push(t);
  }

  // Описания файлов документации — из таблицы в разделе о документации README.
  const docDesc = {};
  for (const m of read(L.readme).matchAll(/^\|\s*\[(?:docs\/)(?:en\/)?([^\]]+)\]\([^)]*\)\s*\|\s*(.+?)\s*\|\s*$/gm)) docDesc[m[1]] = m[2];

  const dir = path.join(ROOT, L.docs);
  const files = fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => f.endsWith('.md')).sort() : [];
  for (const f of files) {
    const source = `${L.docs}/${f}`;
    const tokens = lex(source);
    const h1 = tokens.findIndex((t) => t.type === 'heading' && t.depth === 1);
    const head = tokens[h1];
    const title = head ? head.plain.replace(/^\d+\.\s*/, '') : f;
    const slug = DOC_SLUGS[f] ?? urlSlug(f.replace(/^\d+-|\.md$/g, ''));
    pages.push({ slug, nav: L.nav[slug] ?? title, desc: L.docDesc?.[f] ?? docDesc[f] ?? '', title, head, source, shift: 0, tokens: tokens.filter((_, i) => i !== h1) });
  }

  const groupIndex = (p) => L.groups.findIndex(([g]) => g === p.group);
  const orderIndex = (p) => (ORDER.includes(p.slug) ? ORDER.indexOf(p.slug) : ORDER.length);
  pages.forEach((p, i) => {
    const [ic, group] = META[p.slug] ?? ['file', 'more'];
    Object.assign(p, { icon: ic, group, url: `${L.prefix}/docs/${p.slug}/`, i, lang });
  });
  pages.sort((a, b) => groupIndex(a) - groupIndex(b) || orderIndex(a) - orderIndex(b) || a.i - b.i);

  // Куда ведут якоря каждого исходника: файл целиком — на свою страницу (README — на
  // обзор документации), заголовок — на страницу, где он оказался.
  const anchors = new Map();
  const mainUrl = new Map([[L.readme, `${L.prefix}/docs/`]]);
  for (const p of pages) {
    if (!anchors.has(p.source)) anchors.set(p.source, new Map());
    const map = anchors.get(p.source);
    if (p.head) map.set(p.head.id, `${p.url}#${p.head.id}`);
    for (const t of p.tokens) if (t.type === 'heading') map.set(t.id, `${p.url}#${t.id}`);
    if (!mainUrl.has(p.source)) mainUrl.set(p.source, p.url);
  }
  return { lang, L, pages, intro, anchors, mainUrl };
}

function decode(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

// Ссылка из markdown → адрес на сайте: страницы документации и их якоря — сюда,
// картинки из docs/img (docs/en/img) — рядом, остальные файлы репозитория — на GitHub.
// Якорь, которого нет, попадает в предупреждения сборки.
function resolve(href, page, site) {
  if (!href || /^[a-z][a-z0-9+.-]*:/i.test(href)) return href;
  const cut = href.indexOf('#');
  const file = cut < 0 ? href : href.slice(0, cut);
  const hash = cut < 0 ? '' : decode(href.slice(cut + 1));
  if (!file) {
    const url = site.anchors.get(page.source)?.get(hash);
    if (!url) warnings.push(`${page.source}: #${hash} — нет такого заголовка`);
    return url && !url.startsWith(page.url + '#') ? url : `#${hash}`;
  }
  const target = path.posix.normalize(path.posix.join(path.posix.dirname(page.source), decode(file)));
  if (target.startsWith('docs/en/img/')) return '/en/' + target.replace(/^docs\/en\//, 'docs/');
  if (target.startsWith('docs/img/')) return '/' + target;
  if (site.mainUrl.has(target)) {
    if (!hash) return site.mainUrl.get(target);
    const url = site.anchors.get(target)?.get(hash);
    if (!url) warnings.push(`${page.source}: ${target}#${hash} — нет такого заголовка`);
    return url ?? `${REPO}/blob/main/${target}#${hash}`;
  }
  if (/^docs\/.*\.md$/.test(target) || /^README(\.en)?\.md$/.test(target)) warnings.push(`${page.source}: ${href} — документ другого языка или его нет`);
  return `${REPO}/blob/main/${target}${hash ? '#' + hash : ''}`;
}

// ── Картинки ────────────────────────────────────────────────────────────────
function imageSize(file) {
  if (!fs.existsSync(file)) return null;
  const b = fs.readFileSync(file);
  if (b.toString('ascii', 1, 4) === 'PNG') return { w: b.readUInt32BE(16), h: b.readUInt32BE(20) };
  if (b.toString('ascii', 0, 4) === 'RIFF' && b.toString('ascii', 8, 12) === 'WEBP') {
    const chunk = b.toString('ascii', 12, 16);
    if (chunk === 'VP8X') return { w: 1 + b.readUIntLE(24, 3), h: 1 + b.readUIntLE(27, 3) };
    if (chunk === 'VP8 ') return { w: b.readUInt16LE(26) & 0x3fff, h: b.readUInt16LE(28) & 0x3fff };
    if (chunk === 'VP8L') {
      const bits = b.readUInt32LE(21);
      return { w: 1 + (bits & 0x3fff), h: 1 + ((bits >> 14) & 0x3fff) };
    }
  }
  return null;
}

// Где картинка сайта лежит в репозитории: /docs/img/x → docs/img/x, /en/docs/img/x → docs/en/img/x.
const imageFile = (u) => path.join(ROOT, u.startsWith('/en/docs/img/') ? 'docs/en/img/' + u.slice('/en/docs/img/'.length) : u.slice(1));
// Английского снимка ещё нет — берётся русский.
const localImage = (u) => (u.startsWith('/en/') && !fs.existsSync(imageFile(u)) ? u.slice(3) : u);

// Скриншот из docs/img: рядом может лежать тёмная версия (x.dark.webp) — тогда
// показывается та, что совпадает с темой сайта. На GitHub видна светлая.
function shot(url, alt) {
  url = localImage(url);
  const variant = (u, cls) => {
    const d = imageSize(imageFile(u));
    const size = d ? ` width="${d.w}" height="${d.h}"` : '';
    return `<a class="shot-frame${cls}" href="${esc(u)}"><img src="${esc(u)}" alt="${esc(alt)}"${size} loading="lazy" decoding="async"></a>`;
  };
  const dark = url.replace(/(\.\w+)$/, '.dark$1');
  const hasDark = fs.existsSync(imageFile(dark));
  const imgs = hasDark ? variant(url, ' only-light') + variant(dark, ' only-dark') : variant(url, '');
  return `<figure class="shot">${imgs}${alt ? `<figcaption>${esc(alt)}</figcaption>` : ''}</figure>\n`;
}

// ── Markdown → HTML в стиле панели ──────────────────────────────────────────
const COMMENTED = new Set(['', 'bash', 'sh', 'shell', 'console', 'nginx', 'ini', 'yaml', 'yml', 'conf', 'text', 'toml', 'env', 'apache', 'systemd']);
function highlight(text, lang) {
  const html = esc(text);
  return COMMENTED.has(lang) ? html.replace(/(^|[ \t])(#(?!!).*)$/gm, '$1<span class="c">$2</span>') : html;
}
const align = (a) => (a ? ` style="text-align:${a}"` : '');

let current; // страница, которую сейчас рендерим: от неё считаются относительные ссылки
let currentSite; // её язык: якоря, адреса и слова оформления
const md = new Marked({ gfm: true });
md.use({
  renderer: {
    heading(token) {
      const level = Math.min(6, Math.max(2, token.depth - current.shift));
      if (level <= 3) current.toc.push({ level, id: token.id, text: token.plain });
      const id = esc(token.id);
      return `<h${level} id="${id}">${this.parser.parseInline(token.tokens)}<a class="anchor" href="#${id}" aria-hidden="true" tabindex="-1">#</a></h${level}>\n`;
    },
    paragraph({ tokens }) {
      const content = tokens.filter((t) => !(t.type === 'text' && !t.text.trim()));
      if (content.length === 1 && content[0].type === 'image') return this.parser.parseInline(content);
      return `<p>${this.parser.parseInline(tokens)}</p>\n`;
    },
    code({ text, lang }) {
      const l = (lang || '').split(/\s/)[0].toLowerCase();
      const copy = currentSite.L.t.copy;
      return `<div class="codeblock"><pre class="code"><code>${highlight(text, l)}</code></pre><button class="btn btn-ghost btn-sm code-copy" type="button" title="${copy}" aria-label="${copy}">${icon('copy')}</button></div>\n`;
    },
    blockquote({ tokens }) {
      return `<blockquote class="note">${this.parser.parse(tokens)}</blockquote>\n`;
    },
    table(token) {
      const labels = token.header.map((c) => esc(plain(c.tokens)));
      const head = token.header.map((c, i) => `<th${align(token.align[i])}>${this.parser.parseInline(c.tokens)}</th>`).join('');
      const rows = token.rows
        .map((r) => `<tr>${r.map((c, i) => `<td data-label="${labels[i]}"${align(token.align[i])}><span>${this.parser.parseInline(c.tokens)}</span></td>`).join('')}</tr>`)
        .join('\n');
      return `<div class="card tblcard"><table class="tbl"><thead><tr>${head}</tr></thead><tbody>\n${rows}\n</tbody></table></div>\n`;
    },
    link({ href, title, tokens }) {
      const url = resolve(href, current, currentSite);
      return `<a href="${esc(url)}"${title ? ` title="${esc(title)}"` : ''}>${this.parser.parseInline(tokens)}</a>`;
    },
    image({ href, text }) {
      const url = resolve(href, current, currentSite);
      return /^(\/en)?\/docs\/img\//.test(url) ? shot(url, text) : `<img src="${esc(url)}" alt="${esc(text)}" loading="lazy">`;
    },
    checkbox({ checked }) {
      const t = currentSite.L.t;
      return `<span class="task${checked ? ' task-on' : ''}" role="img" aria-label="${checked ? t.done : t.todo}"></span> `;
    }
  }
});

function render(site, page, tokens) {
  current = page;
  currentSite = site;
  page.toc = [];
  const out = md.parser(Object.assign([...tokens], { links: {} }));
  current = null;
  return out;
}

// ── Каркас страниц ──────────────────────────────────────────────────────────
// Та же страница на другом языке: /docs/x/ ↔ /en/docs/x/.
const other = (lang) => (lang === 'ru' ? 'en' : 'ru');
const counterpart = (url, lang) => (lang === 'ru' ? '/en' + url : url.replace(/^\/en/, '') || '/');

// Переключатель языка: обычная ссылка на ту же страницу другого языка, без параметров —
// поисковик не видит второго адреса у страницы. Выбор запоминает site.js (cookie lang по
// data-lang), а без JavaScript — воркер, по переходу со страницы другого языка.
const langLink = (to, url, lang, label) => `<a href="${counterpart(url, lang)}" hreflang="${to}" lang="${to}" data-lang="${to}">${label}</a>`;
function langSwitch(lang, url, t) {
  const link = (l) => (l === lang ? `<a href="${url}" hreflang="${l}" lang="${l}" aria-current="true">${l.toUpperCase()}</a>` : langLink(l, url, lang, l.toUpperCase()));
  return `<div class="seg seg-lang" role="group" aria-label="${t.lang}">${link('ru')}${link('en')}</div>`;
}

// Версии страницы для поисковиков: русская, английская и английская по умолчанию.
function alternates(lang, url) {
  const ru = lang === 'ru' ? url : counterpart(url, lang);
  const en = lang === 'en' ? url : counterpart(url, lang);
  return `<link rel="alternate" hreflang="ru" href="${ORIGIN}${ru}">
<link rel="alternate" hreflang="en" href="${ORIGIN}${en}">
<link rel="alternate" hreflang="x-default" href="${ORIGIN}${en}">`;
}

// Структурированные данные для поисковиков; «<» экранируется, чтобы текст не закрыл <script>.
// Узлы страницы идут одним графом и ссылаются друг на друга по @id.
const jsonLd = (...nodes) => `<script type="application/ld+json">${JSON.stringify({ '@context': 'https://schema.org', '@graph': nodes }).replace(/</g, '\\u003c')}</script>`;
const ID = { org: `${ORIGIN}/#org`, site: `${ORIGIN}/#website`, app: `${ORIGIN}/#software` };
// Проект как издатель: имя, адрес, знак и репозиторий.
const ORG = { '@type': 'Organization', '@id': ID.org, name: 'MonoPanel', url: `${ORIGIN}/`, logo: `${ORIGIN}/favicon.svg`, sameAs: [REPO] };
// Картинка для карточек ссылок: public/assets/og-<язык>.png, 1200×630 — знак, название и
// дашборд (рисует og/render.sh из og/card.html). Именно PNG: WebP мессенджеры в карточках
// не показывают.
function social(lang) {
  const url = `/assets/og-${lang}.png`;
  const size = imageSize(path.join(SITE, 'public', url));
  if (!size) warnings.push(`${url}: нет картинки для карточек ссылок — её рисует og/render.sh`);
  return { url: `${ORIGIN}${url}`, size };
}

// Заголовок страницы документации для вкладки и выдачи: с хвостом «документация MonoPanel»,
// а если так выходит длиннее 70 знаков (поисковик обрежет) — с коротким «MonoPanel».
const TITLE_MAX = 70;
const DESC_MAX = 160;
function pageTitle(title, suffix) {
  const full = `${title} — ${suffix}`;
  return full.length <= TITLE_MAX ? full : `${title} — MonoPanel`;
}

function layout(site, { title, desc, main, active, toc = '', ld = [], type = 'article' }) {
  const { lang, L } = site;
  const t = L.t;
  const home = `${L.prefix}/`;
  const docsUrl = `${L.prefix}/docs/`;
  const card = social(lang);
  return `<!doctype html>
<html lang="${lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>${esc(title)}</title>
<meta name="description" content="${esc(desc)}">
<link rel="canonical" href="${ORIGIN}${active}">
${alternates(lang, active)}
<meta property="og:type" content="${type}">
<meta property="og:site_name" content="MonoPanel">
<meta property="og:locale" content="${L.og}">
<meta property="og:locale:alternate" content="${LANGS[other(lang)].og}">
<meta property="og:url" content="${ORIGIN}${active}">
<meta property="og:title" content="${esc(title)}">
<meta property="og:description" content="${esc(desc)}">
<meta property="og:image" content="${card.url}">
<meta property="og:image:type" content="image/png">
${card.size ? `<meta property="og:image:width" content="${card.size.w}">\n<meta property="og:image:height" content="${card.size.h}">\n` : ''}<meta property="og:image:alt" content="${esc(t.cardAlt)}">
<meta name="twitter:card" content="summary_large_image">
${ld.length ? jsonLd(...ld) + '\n' : ''}<meta name="theme-color" content="#eef3f8" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#05070c" media="(prefers-color-scheme: dark)">
<link rel="icon" href="/favicon.ico" sizes="32x32">
<link rel="icon" href="/favicon.svg?v=3" type="image/svg+xml">
<link rel="stylesheet" href="/assets/fonts.css">
<link rel="stylesheet" href="/assets/site.css">
<script>try{var t=localStorage.getItem("theme");if(t==="dark"||t==="light")document.documentElement.dataset.theme=t}catch(e){}</script>
<script src="/assets/site.js" defer></script>
</head>
<body class="wide">
<a class="skip" href="#doc">${t.skip}</a>
<div class="glow"></div>
<header class="top">
  <div class="wrap">
    <a class="logo" href="${home}" aria-label="${t.home}">${MARK}<span class="brand">MonoPanel</span></a>
    <nav class="menu" aria-label="${t.sections}">
      ${[...t.menu.map(([hash, label]) => [home + hash, label]), [docsUrl, t.docs]].map(([href, label]) => `<a class="tab${href === docsUrl ? ' tab-on' : ''}" href="${href}">${label}</a>`).join('\n      ')}
    </nav>
    <div class="top-end">
      ${langSwitch(lang, active, t)}
      <div class="seg" role="group" aria-label="${t.theme}">
        <button type="button" data-theme-mode="system" title="${t.system[0]}" aria-label="${t.system[1]}">${icon('monitor')}</button>
        <button type="button" data-theme-mode="light" title="${t.light[0]}" aria-label="${t.light[1]}">${icon('sun')}</button>
        <button type="button" data-theme-mode="dark" title="${t.dark[0]}" aria-label="${t.dark[1]}">${icon('moon')}</button>
      </div>
      <a class="btn" href="${REPO}">GitHub ${icon('external')}</a>
    </div>
  </div>
</header>
<div class="wrap docs${toc ? '' : ' no-toc'}">
  <aside class="side" aria-label="${t.docs}">${sidebar(site, active)}</aside>
  ${main}
  ${toc}
</div>
<footer class="foot">
  <div class="wrap">
    <a class="logo" href="${home}" aria-label="${t.home}">${MARK}<span class="brand">MonoPanel</span></a>
    <nav aria-label="${t.links}">
      <a href="${REPO}">GitHub</a>
      <a href="${REPO}/releases">${t.releases}</a>
      <a href="${docsUrl}">${t.docs}</a>
      <a href="${REPO}/blob/main/SECURITY.md">${t.security}</a>
      ${langLink(other(lang), active, lang, lang === 'ru' ? 'English' : 'Русский')}
      <a href="${REPO}/blob/main/LICENSE">Apache-2.0</a>
    </nav>
  </div>
</footer>
<div class="toast" id="toast" role="status" aria-live="polite"></div>
</body>
</html>
`;
}

function navLinks(site, active) {
  const item = (url, label, ic) =>
    `<a class="nav-item${url === active ? ' nav-on' : ''}" href="${url}"${url === active ? ' aria-current="page"' : ''}>${icon(ic)}<span>${esc(label)}</span></a>`;
  let html = item(`${site.L.prefix}/docs/`, site.L.t.overview, 'home');
  for (const [g, label] of site.L.groups) {
    const list = site.pages.filter((p) => p.group === g);
    if (list.length) html += `<div class="side-group"><span class="label">${label}</span>${list.map((p) => item(p.url, p.nav, p.icon)).join('')}</div>`;
  }
  return html;
}

function sidebar(site, active) {
  return `<nav class="side-nav">${navLinks(site, active)}</nav>`;
}

// На телефоне боковое меню прячется, вместо него — раскрывающийся список над текстом.
function mobileNav(site, active, label) {
  return `<details class="side-m card"><summary><span class="label">${site.L.t.section}</span><span class="side-m-t">${esc(label)}</span>${icon('chevron', 'ic side-m-ic')}</summary><nav class="side-nav">${navLinks(site, active)}</nav></details>`;
}

function tocHtml(site, page) {
  if (page.toc.length < 2) return '';
  const t = site.L.t;
  return `<nav class="toc" aria-label="${t.onPage}"><span class="label">${t.onPage}</span>${page.toc
    .map((h) => `<a class="toc-${h.level}" href="#${esc(h.id)}">${esc(h.text)}</a>`)
    .join('')}</nav>`;
}

function pager(site, page) {
  const t = site.L.t;
  const i = site.pages.indexOf(page);
  const card = (p, dir) =>
    p ? `<a class="card pager-${dir}" href="${p.url}"><span class="label">${dir === 'prev' ? t.prev : t.next}</span><span class="pager-t">${esc(p.nav)}</span></a>` : '<span></span>';
  return `<nav class="pager" aria-label="${t.neighbours}">${card(site.pages[i - 1], 'prev')}${card(site.pages[i + 1], 'next')}</nav>`;
}

// ── Иконки ──────────────────────────────────────────────────────────────────
// Те же пути, что в web/src/lib/components/Icon.svelte, плюс то, чего в панели нет.
function iconSprite() {
  const src = read('web/src/lib/components/Icon.svelte');
  const found = [...src.matchAll(/^\s*([a-z]+):\s*'([^']+)'/gm)].map((m) => [m[1], m[2]]);
  if (found.length < 20) throw new Error('Icon.svelte: не нашёл пути иконок — поменялся формат файла?');
  const extra = [['copy', 'M9 9h12v12H9zM15 9V3H3v12h6']];
  const symbols = [...found, ...extra].map(([n, d]) => `<symbol id="i-${n}" viewBox="0 0 24 24"><path d="${d}"/></symbol>`);
  return `<svg xmlns="http://www.w3.org/2000/svg">${symbols.join('')}</svg>\n`;
}

// ── Сборка ──────────────────────────────────────────────────────────────────
function write(rel, content) {
  const file = path.join(OUT, rel);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
}

// Хлебные крошки для поисковиков: сайт → документация → страница.
function crumbsLd(site, ...tail) {
  const items = [['MonoPanel', `${site.L.prefix}/`], [site.L.t.docs, `${site.L.prefix}/docs/`], ...tail];
  return {
    '@type': 'BreadcrumbList',
    itemListElement: items.map(([name, url], i) => ({ '@type': 'ListItem', position: i + 1, name, item: `${ORIGIN}${url}` }))
  };
}

// Страница документации как техническая статья о программе; дата правки — та же, что в
// карте сайта (последний коммит исходника).
function articleLd(site, page) {
  const { lang, L } = site;
  const url = `${ORIGIN}${page.url}`;
  const modified = lastmod(page.source);
  return {
    '@type': 'TechArticle',
    '@id': `${url}#article`,
    headline: page.title,
    description: page.desc || page.title,
    url,
    mainEntityOfPage: url,
    inLanguage: lang,
    ...(modified ? { dateModified: modified } : {}),
    image: social(lang).url,
    isPartOf: { '@type': 'WebSite', '@id': ID.site, name: 'MonoPanel', url: `${ORIGIN}/` },
    about: { '@id': ID.app, name: 'MonoPanel' },
    author: { '@id': ID.org },
    publisher: ORG
  };
}

function buildDocs(site) {
  const { L } = site;
  const t = L.t;
  for (const page of site.pages) {
    const body = render(site, page, page.tokens);
    const group = L.groups.find(([g]) => g === page.group)[1];
    const main = `<main class="doc" id="doc">
    ${mobileNav(site, page.url, page.nav)}
    <div class="crumbs"><a href="${L.prefix}/docs/">${t.docs}</a>${icon('chevron')}<span>${group}</span></div>
    <h1 class="page-title"${page.head ? ` id="${esc(page.head.id)}"` : ''}>${esc(page.title)}</h1>
    <div class="prose">${body}</div>
    ${pager(site, page)}
    <a class="edit" href="${REPO}/blob/main/${page.source}${page.source === L.readme ? '#' + page.head.id : ''}">${icon('pencil')}${t.source}</a>
  </main>`;
    write(`${L.prefix.slice(1)}/docs/${page.slug}/index.html`.replace(/^\//, ''), layout(site, { title: pageTitle(page.title, t.suffix), desc: page.desc || page.title, main, active: page.url, toc: tocHtml(site, page), ld: [crumbsLd(site, [page.nav, page.url]), articleLd(site, page)] }));
  }

  // Обзор: вступление README и карточки разделов.
  const docs = `${L.prefix}/docs/`;
  const home = { source: L.readme, url: docs, shift: 1 };
  const introHtml = render(site, home, site.intro.filter((tk) => tk.type === 'paragraph' && !L.introSkip.test(tk.raw)).slice(0, 2));
  const heroShot = fs.existsSync(path.join(ROOT, 'docs/img/dashboard.webp')) ? shot(`${L.prefix}/docs/img/dashboard.webp`, t.heroAlt) : '';
  const cards = L.groups
    .map(([g, label]) => {
      const list = site.pages.filter((p) => p.group === g);
      if (!list.length) return '';
      return `<section class="home-group"><h2 class="label">${label}</h2><div class="grid grid-3">${list
        .map((p) => `<a class="card feat doc-card" href="${p.url}"><div class="feat-h"><span class="feat-ic">${icon(p.icon)}</span><h3>${esc(p.nav)}</h3></div><p>${esc(p.desc)}</p></a>`)
        .join('')}</div></section>`;
    })
    .join('\n');
  write(
    `${L.prefix.slice(1)}/docs/index.html`.replace(/^\//, ''),
    layout(site, {
      title: t.docsTitle,
      desc: t.docsDesc,
      active: docs,
      type: 'website',
      ld: [crumbsLd(site)],
      main: `<main class="doc doc-home" id="doc">
    ${mobileNav(site, docs, t.overview)}
    <h1 class="page-title">${t.docs}</h1>
    <div class="prose lead-prose">${introHtml}</div>
    ${heroShot}
    ${cards}
  </main>`
    })
  );
}

fs.rmSync(OUT, { recursive: true, force: true });
fs.cpSync(path.join(SITE, 'public'), OUT, { recursive: true });
write('assets/icons.svg', iconSprite());
if (fs.existsSync(path.join(ROOT, 'docs/img'))) fs.cpSync(path.join(ROOT, 'docs/img'), path.join(OUT, 'docs/img'), { recursive: true });
if (fs.existsSync(path.join(ROOT, 'docs/en/img'))) fs.cpSync(path.join(ROOT, 'docs/en/img'), path.join(OUT, 'en/docs/img'), { recursive: true });

const sites = Object.keys(LANGS).map(collect);
for (const site of sites) buildDocs(site);

// ── Главная ─────────────────────────────────────────────────────────────────
// Главная лежит в public/ готовой; сборка вписывает в её копию в dist/ то, что берётся из
// репозитория: версию с датой релиза (<!-- build:release -->), блоки сравнения и вопросов
// из content/home.mjs (<!-- build:sections -->) и структурированные данные.
const APP = {
  ru: {
    kind: 'Панель управления веб-хостингом',
    os: 'Linux: Debian 12/13, Ubuntu 22.04/24.04/26.04, AlmaLinux, Rocky Linux и Oracle Linux 9/10',
    features: ['Сайты: nginx + php-fpm, nginx + Apache (на Debian и Ubuntu) или прокси на своё приложение', 'PHP 5.6–8.5 параллельно, пул php-fpm на сайт', 'MySQL и Percona Server 8.4', "Let's Encrypt по HTTP-01 и DNS-01, Sectigo и другие центры с ключами EAB", 'Почта: postfix, dovecot, DKIM, Roundcube', 'Бэкапы restic: local, SFTP, S3, B2, REST', 'Firewall nftables и fail2ban', 'Переезд с другой MonoPanel, FASTPANEL и BitrixVM', 'Web UI, CLI, TUI и REST API']
  },
  en: {
    kind: 'Web hosting control panel',
    os: 'Linux: Debian 12/13, Ubuntu 22.04/24.04/26.04, AlmaLinux, Rocky Linux and Oracle Linux 9/10',
    features: ['Sites: nginx + php-fpm, nginx + Apache (on Debian and Ubuntu) or a proxy to your own application', 'PHP 5.6–8.5 side by side, a php-fpm pool per site', 'MySQL and Percona Server 8.4', "Let's Encrypt over HTTP-01 and DNS-01, Sectigo and other authorities with EAB keys", 'Mail: postfix, dovecot, DKIM, Roundcube', 'restic backups: local, SFTP, S3, B2, REST', 'nftables firewall and fail2ban', 'Migration from another MonoPanel, FASTPANEL and BitrixVM', 'Web UI, CLI, TUI and REST API']
  }
};

// {version}, {date} и {notes} в текстах главной. Без версии или даты текст с ними
// оказался бы неправдой, поэтому такой пункт сборка пропускает (и предупреждает выше).
function fill(text, L) {
  const vars = { version: RELEASE?.version, date: RELEASE?.date ? longDate(RELEASE.date, L) : null, notes: RELEASE?.notes };
  let missing = false;
  const out = text.replace(/\{(version|date|notes)\}/g, (_, k) => {
    if (!vars[k]) missing = true;
    return vars[k] ?? '';
  });
  return missing ? null : out;
}
const untag = (html) => html.replace(/<[^>]+>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&');

// Версия и дата релиза в шапке главной — текстом, а не запросом к GitHub из браузера:
// их видят и поисковики, и те, у кого GitHub недоступен.
function releaseTags(L) {
  if (!RELEASE) return '';
  const tag = `<a class="tag tag-accent" href="${RELEASE.notes}"><span class="dot dot-live"></span><span>v${RELEASE.version}</span></a>`;
  return RELEASE.date ? `${tag}\n        <span class="tag tag-muted">${L.t.released} <time datetime="${RELEASE.date}">${longDate(RELEASE.date, L)}</time></span>` : tag;
}

function homeSections(lang, L) {
  const { compare, faq } = HOME[lang];
  const list = (items) => items.map((i) => fill(i, L)).filter(Boolean).map((i) => `<li>${i}</li>`).join('');
  const cards = compare.cards
    .map((c) => `<article class="card cmp"><span class="label">${c.label}</span><h3>${c.title}</h3><ul>${list(c.items)}</ul>${c.note ? `<p class="cmp-note">${c.note}</p>` : ''}</article>`)
    .join('\n      ');
  const questions = faq.items.map((i) => ({ q: i.q, a: fill(i.a, L) })).filter((i) => i.a);
  const items = questions
    .map(({ q, a }) => `<details class="card faq-item"><summary><h3>${q}</h3>${icon('chevron', 'ic faq-ic')}</summary><p>${a}</p></details>`)
    .join('\n      ');
  const html = `<section class="section" id="compare">
    <div class="head">
      <div>
        <h2 class="page-title">${compare.title}</h2>
        <p>${compare.lead}</p>
      </div>
    </div>
    <div class="grid grid-2">
      ${cards}
    </div>
  </section>

  <section class="section" id="faq">
    <div class="head">
      <div>
        <h2 class="page-title">${faq.title}</h2>
        <p>${faq.lead}</p>
      </div>
    </div>
    <div class="faq">
      ${items}
    </div>
  </section>`;
  // Разметка вопросов — тот же текст, что на странице, без тегов.
  const ld = { '@type': 'FAQPage', '@id': `${ORIGIN}${L.prefix}/#faq`, inLanguage: lang, mainEntity: questions.map(({ q, a }) => ({ '@type': 'Question', name: q, acceptedAnswer: { '@type': 'Answer', text: untag(a) } })) };
  return { html, ld };
}

// Метка в готовой странице, на место которой сборка ставит своё. Пропала метка — сборка
// останавливается: иначе страница молча осталась бы без блока.
function inject(html, mark, content, file) {
  const at = `<!-- build:${mark} -->`;
  if (!html.includes(at)) throw new Error(`${file}: нет метки ${at}`);
  return html.replace(at, content);
}

for (const { lang, L } of sites) {
  const rel = path.join(L.prefix.slice(1), 'index.html');
  const file = path.join(OUT, rel);
  let html = fs.readFileSync(file, 'utf8');
  const desc = untag(/<meta name="description" content="([^"]*)"/.exec(html)?.[1] ?? '');
  const sections = homeSections(lang, L);
  const page = `${ORIGIN}${L.prefix}/`;
  const app = {
    '@type': 'SoftwareApplication',
    '@id': ID.app,
    name: 'MonoPanel',
    url: page,
    description: desc,
    applicationCategory: 'DeveloperApplication',
    applicationSubCategory: APP[lang].kind,
    operatingSystem: APP[lang].os,
    ...(RELEASE ? { softwareVersion: RELEASE.version, releaseNotes: RELEASE.notes } : {}),
    ...(RELEASE?.date ? { dateModified: RELEASE.date } : {}),
    softwareRequirements: 'root, systemd',
    softwareHelp: { '@type': 'CreativeWork', url: `${ORIGIN}${L.prefix}/docs/` },
    license: 'https://www.apache.org/licenses/LICENSE-2.0',
    isAccessibleForFree: true,
    offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
    downloadUrl: `${REPO}/releases`,
    installUrl: `${ORIGIN}${L.prefix}/docs/install/`,
    screenshot: `${ORIGIN}${localImage(`${L.prefix}/docs/img/dashboard.webp`)}`,
    image: social(lang).url,
    sameAs: [REPO],
    inLanguage: ['ru', 'en'],
    featureList: APP[lang].features,
    author: { '@id': ID.org },
    publisher: { '@id': ID.org }
  };
  const site = { '@type': 'WebSite', '@id': ID.site, name: 'MonoPanel', url: `${ORIGIN}/`, inLanguage: ['ru', 'en'], publisher: { '@id': ID.org } };
  html = inject(html, 'release', releaseTags(L), rel);
  html = inject(html, 'sections', sections.html, rel);
  fs.writeFileSync(file, html.replace('</head>', `${jsonLd(ORG, site, app, sections.ld)}\n</head>`));
}

// ── llms.txt и llms-full.txt ────────────────────────────────────────────────
// Краткая справка о проекте и вся английская документация одним файлом Markdown — для
// языковых моделей и агентов (llmstxt.org). Список страниц и их описания — те же, что в
// меню документации, тексты — исходники страниц, так что отдельно их вести не нужно.
// Страницы из OPTIONAL уходят в раздел «Optional»: их можно пропустить, если мало места.
const OPTIONAL = ['roadmap', 'testbed', 'development'];

// Ссылки и картинки в Markdown — полными адресами сайта: в общем файле относительные
// никуда не ведут. Правятся только адреса, остальной текст остаётся как в исходнике.
function absolute(href, page, site, image) {
  const url = resolve(href, page, site);
  if (!url) return href;
  if (url.startsWith('#')) return `${ORIGIN}${page.url}${url}`;
  if (url.startsWith('/')) return ORIGIN + (image ? localImage(url) : url);
  return url;
}
// Ссылки и картинки внутри токена, без вложенных в другие ссылки.
function linksIn(tokens, out = []) {
  for (const t of tokens ?? []) {
    if (t.type === 'link' || t.type === 'image') {
      out.push(t);
      continue;
    }
    linksIn(t.tokens, out);
    linksIn(t.items, out);
    for (const cell of [...(t.header ?? []), ...(t.rows ?? []).flat()]) linksIn(cell.tokens, out);
  }
  return out;
}
function relink(raw, links, page, site) {
  let out = '';
  let pos = 0;
  for (const t of links) {
    const at = raw.indexOf(t.raw, pos);
    if (at < 0) {
      warnings.push(`llms-full.txt: ${page.source}: ссылка ${t.href} осталась как в исходнике`);
      continue;
    }
    let link = t.type === 'link' ? relink(t.raw, linksIn(t.tokens), page, site) : t.raw;
    const to = absolute(t.href, page, site, t.type === 'image');
    const cut = link.lastIndexOf(`](${t.href}`);
    if (to !== t.href && cut >= 0) link = link.slice(0, cut + 2) + to + link.slice(cut + 2 + t.href.length);
    out += raw.slice(pos, at) + link;
    pos = at + t.raw.length;
  }
  return out + raw.slice(pos);
}
function markdown(site, page, tokens) {
  return tokens
    .map((t) => {
      // Раздел README — страница со своим заголовком: его подзаголовки поднимаются на уровень.
      if (t.type === 'heading' && page.shift && t.raw.startsWith('#')) return relink(t.raw.slice(page.shift), linksIn(t.tokens), page, site);
      if (t.type === 'def') {
        const to = absolute(t.href, page, site, false);
        return to === t.href ? t.raw : t.raw.replace(t.href, to);
      }
      return t.type === 'code' ? t.raw : relink(t.raw, linksIn([t]), page, site);
    })
    .join('')
    .trim();
}

{
  const site = sites.find((s) => s.lang === 'en');
  const { L } = site;
  const entry = (p) => `- [${p.nav}](${ORIGIN}${p.url}): ${p.desc || p.title}`;
  const groups = L.groups
    .map(([g, label]) => [label, site.pages.filter((p) => p.group === g && !OPTIONAL.includes(p.slug))])
    .filter(([, list]) => list.length)
    .map(([label, list]) => `## ${label}\n\n${list.map(entry).join('\n')}`);
  const optional = [
    ...site.pages.filter((p) => OPTIONAL.includes(p.slug)).map(entry),
    `- [Full documentation in one file](${ORIGIN}/llms-full.txt): every page above as Markdown`,
    `- [Source code on GitHub](${REPO})`,
    `- [Releases](${REPO}/releases): packages, checksums and release notes`,
    `- [Security policy](${REPO}/blob/main/SECURITY.md)`,
    '- [Live demo](https://demo.monopanel.app/): the real web UI over a pretend server'
  ];
  const vars = {
    version: RELEASE?.version ?? 'see the releases page',
    released: RELEASE?.date ? `, released on ${RELEASE.date}` : '',
    sections: [...groups, `## Optional\n\n${optional.join('\n')}`].join('\n\n')
  };
  write('llms.txt', fs.readFileSync(path.join(SITE, 'content/llms.md'), 'utf8').replace(/\{\{(\w+)\}\}/g, (m, k) => vars[k] ?? m).trim() + '\n');

  // Вступление README без значков и строки с языками, затем страницы в порядке меню.
  const intro = markdown(site, { source: L.readme, url: `${L.prefix}/docs/`, shift: 0 }, site.intro.filter((t) => t.type !== 'heading' && !/^\[!\[|^English ·/.test(t.raw))).replace(/\n{3,}/g, '\n\n');
  const ordered = [...site.pages.filter((p) => !OPTIONAL.includes(p.slug)), ...site.pages.filter((p) => OPTIONAL.includes(p.slug))];
  const body = ordered.map((p) => `# ${p.title}\n\nSource: ${ORIGIN}${p.url}\n\n${markdown(site, p, p.tokens)}`);
  const head = `# MonoPanel documentation\n\n> The full English documentation of MonoPanel${RELEASE ? ` ${RELEASE.version}` : ''} as one Markdown file, built from the repository (${REPO}). The index with a summary is at ${ORIGIN}/llms.txt; the same pages as HTML start at ${ORIGIN}${L.prefix}/docs/.\n\n${intro}`;
  write('llms-full.txt', [head, ...body].join('\n\n---\n\n') + '\n');
}

// Карта сайта для поисковиков: главная, обзор документации и все её страницы на обоих
// языках, у каждой — ссылки на версии и дата последней правки исходника. У главной это
// самая поздняя из дат её страницы, её текстов и релиза, который на ней назван.
const modOf = new Map();
for (const s of sites) {
  modOf.set(`${s.L.prefix}/`, latest(lastmod(`site/public${s.L.prefix}/index.html`), lastmod('site/content/home.mjs'), history ? RELEASE?.date : ''));
  modOf.set(`${s.L.prefix}/docs/`, lastmod(s.L.readme));
  for (const p of s.pages) modOf.set(p.url, lastmod(p.source));
}
const urlTag = (u) => `<url><loc>${ORIGIN}${u}</loc>${modOf.get(u) ? `<lastmod>${modOf.get(u)}</lastmod>` : ''}`;
const ruUrls = ['/', '/docs/', ...sites[0].pages.map((p) => p.url)];
const entries = ruUrls.flatMap((ru) => {
  const en = counterpart(ru, 'ru');
  const alt = `\n    <xhtml:link rel="alternate" hreflang="ru" href="${ORIGIN}${ru}"/>\n    <xhtml:link rel="alternate" hreflang="en" href="${ORIGIN}${en}"/>\n    <xhtml:link rel="alternate" hreflang="x-default" href="${ORIGIN}${en}"/>\n  `;
  return [`  ${urlTag(ru)}${alt}</url>`, `  ${urlTag(en)}${alt}</url>`];
});
write('sitemap.xml', `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">\n${entries.join('\n')}\n</urlset>\n`);

// ── Проверки собранных страниц ──────────────────────────────────────────────
// То, что портит выдачу и замечается не сразу: одинаковые title или description у двух
// страниц, слишком длинные title и description, не один h1, картинка без alt, адрес с
// ?lang=, расхождение карточки с title и description, картинка карточки не в PNG или JPEG,
// ссылка на страницу другого языка мимо переключателя.
{
  const seen = { title: new Map(), description: new Map() };
  const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(dir, e.name)) : e.name.endsWith('.html') ? [path.join(dir, e.name)] : []));
  for (const file of walk(OUT).sort()) {
    const html = fs.readFileSync(file, 'utf8');
    const url = '/' + path.relative(OUT, file).split(path.sep).join('/').replace(/index\.html$/, '');
    if (/<meta name="robots" content="[^"]*noindex/.test(html)) continue;
    const meta = { title: /<title>([^<]*)<\/title>/.exec(html)?.[1], description: /<meta name="description" content="([^"]*)"/.exec(html)?.[1] };
    for (const [key, value] of Object.entries(meta)) {
      if (!value) warnings.push(`${url}: нет ${key}`);
      else if (seen[key].has(value)) warnings.push(`${url}: ${key} тот же, что у ${seen[key].get(value)}`);
      else seen[key].set(value, url);
    }
    for (const [key, max] of [['title', TITLE_MAX], ['description', DESC_MAX]]) {
      const n = untag(meta[key] ?? '').length;
      if (n > max) warnings.push(`${url}: ${key} длиной ${n} — в выдаче обрежется, нужно не больше ${max}`);
    }
    const og = /<meta property="og:title" content="([^"]*)"/.exec(html)?.[1];
    if (og !== meta.title) warnings.push(`${url}: og:title отличается от title`);
    const ogDesc = /<meta property="og:description" content="([^"]*)"/.exec(html)?.[1];
    if (ogDesc !== meta.description) warnings.push(`${url}: og:description отличается от description`);
    if (!/<meta property="og:image" content="[^"]+\.(png|jpe?g)">/.test(html)) warnings.push(`${url}: og:image не PNG и не JPEG — мессенджеры карточку не покажут`);
    if (!html.includes(`<link rel="canonical" href="${ORIGIN}${url}">`)) warnings.push(`${url}: canonical не на свой адрес`);
    for (const need of ['hreflang="ru"', 'hreflang="en"', 'hreflang="x-default"', 'property="og:description"', 'property="og:image"', 'name="twitter:card"']) if (!html.includes(need)) warnings.push(`${url}: нет ${need}`);
    const h1 = (html.match(/<h1\b/g) ?? []).length;
    if (h1 !== 1) warnings.push(`${url}: заголовков h1 — ${h1}, должен быть один`);
    const noAlt = (html.match(/<img\b[^>]*>/g) ?? []).filter((img) => !/\balt="[^"]+"/.test(img)).length;
    if (noAlt) warnings.push(`${url}: картинок без alt — ${noAlt}`);
    if (/href="[^"]*[?&]lang=/.test(html.replace(/href="https?:\/\/(?!monopanel\.app)[^"]*"/g, ''))) warnings.push(`${url}: ссылка с ?lang= — у страницы появится второй адрес`);
    // Воркер считает переход на страницу другого языка выбором языка (src/worker.js), поэтому
    // вести туда может только переключатель — ссылка с data-lang.
    const english = (p) => p === '/en' || p.startsWith('/en/');
    for (const [, attrs] of html.matchAll(/<a\b([^>]*)>/g)) {
      const href = /\bhref="([^"]*)"/.exec(attrs)?.[1] ?? '';
      const to = (href.startsWith(ORIGIN) ? href.slice(ORIGIN.length) || '/' : href).split(/[?#]/)[0];
      if (!to.startsWith('/') || /\.[a-z0-9]+$/i.test(to) || /\bdata-lang=/.test(attrs)) continue;
      if (english(to) !== english(url)) warnings.push(`${url}: ссылка ${href} ведёт на страницу другого языка — посетителю сменится язык сайта`);
    }
  }
}

// Страница, которой нет на другом языке: переключатель и hreflang вели бы в 404.
const slugs = (s) => new Set(s.pages.map((p) => p.slug));
for (const [a, b] of [[sites[0], sites[1]], [sites[1], sites[0]]]) {
  for (const slug of slugs(a)) if (!slugs(b).has(slug)) warnings.push(`${a.lang}: /docs/${slug}/ — нет в ${b.lang}`);
}
for (const w of new Set(warnings)) console.warn(`предупреждение: ${w}`);
console.log(`dist: ${sites.map((s) => `${s.lang} — ${s.pages.length} страниц документации + обзор`).join(', ')}`);
