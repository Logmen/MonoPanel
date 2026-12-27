import { t, tn, dateLocale } from './i18n/index.svelte';

type ErrorDetail = { message: string; location?: string; value?: unknown };

export class ApiError extends Error {
  status: number;
  detail: string;
  errors?: ErrorDetail[];
  /** Seconds until the API takes another try (Retry-After); 0 when it names none. */
  wait: number;
  constructor(status: number, detail: string, errors?: ErrorDetail[], wait = 0) {
    super(detail);
    this.status = status;
    this.detail = detail;
    this.errors = errors;
    this.wait = wait;
  }
  get text(): string {
    // The limit on tries of a password or a code: who meets it is a person in
    // front of a form, so it is said in the page's language.
    if (this.status === 429 && this.wait > 0) return t('common.tooMany', { wait: waitText(this.wait) });
    // The API names the field for a script that left the current password out;
    // the forms always send it, so here it is a wrong one.
    if ((this.status === 403 && /\((current_)?password\)$/.test(this.detail)) || (this.status === 401 && this.detail === 'invalid password')) return t('common.wrongPassword');
    if (this.errors?.length) return this.detail + ': ' + this.errors.map((e) => (e.location ? e.location.replace(/^body\./, '') + ' — ' : '') + e.message).join('; ');
    return this.detail;
  }
  /** The text the error's detail at a location carries: the record a mail domain needs (proof.name…). */
  value(location: string): string {
    const v = this.errors?.find((e) => e.location === location)?.value;
    return typeof v === 'string' ? v : '';
  }
}

// nameHolders are the accounts that already have the host name a request
// gives the panel or its mail server, "" when that is not why it was
// refused. The same request with shared_name takes the name all the same.
export const nameHolders = (e: unknown): string => (e instanceof ApiError ? e.value('shared_name') : '');

// waitText is a wait rounded up to the unit people count it in, like the API's
// own words for it.
function waitText(sec: number): string {
  if (sec > 5400) return tn('common.waitHours', Math.ceil(sec / 3600));
  if (sec > 90) return tn('common.waitMinutes', Math.ceil(sec / 60));
  return tn('common.waitSeconds', Math.ceil(sec));
}
const waitOf = (res: Response): number => Number(res.headers.get('Retry-After')) || 0;

// safePath refuses a request path a name could have bent: the pages build
// paths from stored names (a login, an app, a mailbox), and a "." or ".."
// segment would make the browser send the request to another endpoint (a
// Delete click on one account landing on another). The API validates every
// name; this is the second line.
function safePath(path: string): string {
  const p = path.split('?')[0];
  if (p.includes('#') || p.split('/').some((seg) => seg === '.' || seg === '..' || /^%2e(%2e)?$/i.test(seg))) {
    throw new ApiError(400, 'refused: the request path has a "." or ".." segment');
  }
  return path;
}

export async function api<T = unknown>(path: string, init: RequestInit & { json?: unknown } = {}): Promise<T> {
  path = safePath(path);
  const headers: Record<string, string> = { Accept: 'application/json', ...((init.headers as Record<string, string>) || {}) };
  let body = init.body;
  if (init.json !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(init.json);
  }
  const res = await fetch('/api/v1' + path, { ...init, headers, body, credentials: 'same-origin' });
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  if (!res.ok) throw new ApiError(res.status, data?.detail || data?.title || res.statusText, data?.errors, waitOf(res));
  return data as T;
}

// Файловый менеджер работает с сырым телом: содержимое файла — не JSON.
async function fail(res: Response): Promise<never> {
  const text = await res.text();
  let data: any = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = null; }
  throw new ApiError(res.status, data?.detail || data?.title || text || res.statusText, data?.errors, waitOf(res));
}

// apiText читает текст не длиннее max байт, null — если файл больше: у
// символьной ссылки в списке стоит её собственная длина, а не длина файла,
// и узнать её можно только из ответа.
export async function apiText(path: string, max: number): Promise<string | null> {
  const res = await fetch('/api/v1' + safePath(path), { credentials: 'same-origin' });
  if (!res.ok) await fail(res);
  if (Number(res.headers.get('Content-Length')) > max) {
    await res.body?.cancel();
    return null;
  }
  return res.text();
}

export async function apiPutRaw(path: string, body: BodyInit): Promise<void> {
  const res = await fetch('/api/v1' + safePath(path), {
    method: 'PUT',
    body,
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/octet-stream' }
  });
  if (!res.ok) await fail(res);
}

// A finished job's stream sends only its snapshot and ends; EventSource would
// reconnect to it every few seconds for as long as the page stays open (and
// call onEvent with the same snapshot each time), so it is closed right there.
const finishedJob = (data: any) => ['done', 'failed', 'cancelled'].includes(data?.job?.status);

export function jobEvents(id: number, onEvent: (type: string, data: any) => void): () => void {
  const es = new EventSource(`/api/v1/jobs/${id}/events`);
  for (const t of ['snapshot', 'queued', 'started', 'progress', 'log', 'done', 'failed', 'cancelled', 'ping']) {
    es.addEventListener(t, (e) => {
      let data: any = null;
      try {
        data = JSON.parse((e as MessageEvent).data);
        onEvent(t, data);
      } catch {
        /* ignore */
      }
      if (t === 'done' || t === 'failed' || t === 'cancelled' || (t === 'snapshot' && finishedJob(data))) es.close();
    });
  }
  es.onerror = () => {};
  return () => es.close();
}

export function bytes(n: number | undefined | null): string {
  const units = (['common.unit.b', 'common.unit.kb', 'common.unit.mb', 'common.unit.gb', 'common.unit.tb'] as const).map((k) => t(k));
  if (!n) return '0 ' + units[0];
  let f = n;
  let i = 0;
  while (f >= 1024 && i < units.length - 1) {
    f /= 1024;
    i++;
  }
  return f.toFixed(i === 0 ? 0 : 1) + ' ' + units[i];
}

export function when(s: string | null | undefined): string {
  if (!s) return '—';
  const d = new Date(s);
  return isNaN(d.getTime()) ? s : d.toLocaleString(dateLocale(), { dateStyle: 'short', timeStyle: 'short' });
}

// certDay is the day a certificate's validity starts or ends, in UTC and
// saying so — the day the CLI, the doctor and the job logs show for it
// (store.CertDay), whatever the browser's zone.
export function certDay(s: string | null | undefined): string {
  if (!s) return '—';
  const d = new Date(s);
  return isNaN(d.getTime()) ? s : `${d.toLocaleDateString(dateLocale(), { timeZone: 'UTC' })} UTC`;
}

// daysLeft is a certificate's expiry: its day (certDay) and the whole days
// left, or that it has expired.
export function daysLeft(s: string | null | undefined): string {
  if (!s) return '—';
  const ms = new Date(s).getTime() - Date.now();
  return `${certDay(s)} (${ms <= 0 ? t('common.expired') : tn('common.days', Math.floor(ms / 86400000))})`;
}
