<script lang="ts">
  import { onMount } from 'svelte';
  import { api, ApiError } from '$lib/api';
  import { notify } from '$lib/state.svelte';
  import JobLog from '$lib/components/JobLog.svelte';
  import PageHead from '$lib/components/PageHead.svelte';
  import Empty from '$lib/components/Empty.svelte';
  import Icon from '$lib/components/Icon.svelte';
  import Confirm, { type Ask } from '$lib/components/Confirm.svelte';
  import { t, type MsgKey } from '$lib/i18n/index.svelte';
  import { canonicalAddr } from '$lib/addr';
  let fw = $state<any>(null);
  let error = $state('');
  let job = $state<number | null>(null);
  let rule = $state({ kind: 'allow', proto: 'tcp', port: '', source: '', comment: '' });
  let ban = $state('');
  let ask = $state<Ask | null>(null);
  const fail = (e: unknown) => { error = e instanceof ApiError ? e.text : String(e); notify(error, 'err'); };
  async function load() { try { fw = await api('/firewall'); } catch (e: any) { error = e.text || String(e); } }
  onMount(load);
  // fail2ban приходит и неустановленным — ради списка доверенных адресов,
  // который хранится и до установки; таблица jail'ов есть только у установленного.
  const f2b = $derived(fw?.fail2ban?.installed ? fw.fail2ban : null);
  const trusted = $derived<string[]>(fw?.fail2ban?.trusted ?? fw?.trusted ?? []);
  // Протокол по умолчанию — как у mp firewall allow (tcp) и deny (any), пока
  // человек не выбрал его сам.
  let protoTouched = false;
  $effect(() => { const kind = rule.kind; if (!protoTouched) rule.proto = kind === 'deny' ? 'any' : 'tcp'; });
  // Toasts name the result in the person's language; an unknown action falls back to the raw verb.
  const actDone: Record<string, MsgKey> = { apply: 'firewall.applied', enable: 'firewall.enabled', disable: 'firewall.disabled', ban: 'firewall.banned', unban: 'firewall.unbanned' };
  const done = (a: string) => (actDone[a] ? t(actDone[a]) : a);
  // Порт — как его примет API: N или N-M, 1-65535, N<=M (больше 65535 и
  // перевёрнутый диапазон nft не берёт, а с ними и всю таблицу).
  function portOk(p: string): boolean {
    const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(p.trim());
    if (!m) return false;
    const lo = Number(m[1]), hi = m[2] ? Number(m[2]) : lo;
    return lo >= 1 && hi <= 65535 && lo <= hi;
  }
  const portBad = $derived(rule.port.trim() !== '' && !portOk(rule.port));
  // Без порта и без источника правило совпало бы с любым пакетом — allow
  // открыл бы весь сервер; API такое не примет.
  const ruleEmpty = $derived(!rule.port.trim() && !rule.source.trim());
  // allow от 0.0.0.0/0 или ::/0 без порта — тот же голый accept для целого
  // семейства адресов, проверяемый раньше всех deny; API его не примет.
  const ruleOpensAll = $derived(rule.kind === 'allow' && !rule.port.trim() && /\/0$/.test(rule.source.trim()));
  // Порты служб по службам: «mail 25,110 · webmail 2096 · http3 udp/443».
  const alsoOpen = $derived.by(() => {
    const by = new Map<string, string[]>();
    for (const p of fw?.service_ports ?? []) {
      const v = p.proto === 'udp' ? `udp/${p.port}` : String(p.port);
      by.set(p.service, [...(by.get(p.service) ?? []), v]);
    }
    return [...by].map(([svc, ports]) => `${svc} ${ports.join(',')}`).join(' · ');
  });
  const skipped = $derived(new Map<number, string>((fw?.skipped ?? []).map((s: any) => [s.id, s.problem])));
  // Deny с источником, часть которого пропускает allow с источником (он
  // проверяется раньше): номера этих allow по номеру deny.
  const exceptedIn = (st: any) => new Map<number, string>((st?.excepted ?? []).map((e: any) => [e.id, e.allows.map((id: number) => '#' + id).join(', ')]));
  const excepted = $derived(exceptedIn(fw));
  const firewalldWhat = $derived(fw?.firewalld ? t('firewall.firewalldWhat', { zone: fw.firewalld.zone || '?', services: fw.firewalld.services.join(' ') || '—', ports: fw.firewalld.ports.join(' ') || '—' }) : '');
  async function act(a: string) {
    error = '';
    try {
      fw = await api(`/firewall/${a}`, { method: 'POST' });
      notify(`Firewall: ${done(a)}`);
      // Выключение, после которого firewalld не принял сервер обратно: API
      // говорит об этом в ответе, и это остаётся на странице.
      if (fw?.warning) { error = fw.warning; notify(fw.warning, 'err'); }
    } catch (e) { fail(e); }
  }
  // Таблица, с которой что-то не так: нет, изменена вручную, с прежними
  // правилами. API до этой версии говорит только, загружена ли она.
  const tableState = $derived(!fw?.enabled ? 'off' : (fw.table ?? (fw.active ? 'loaded' : 'missing')));
  const tableTag: Record<string, MsgKey> = { missing: 'firewall.notLoaded', changed: 'firewall.tableChanged', outdated: 'firewall.tableOutdated', unknown: 'firewall.tableUnknown' };
  const tableHint: Record<string, MsgKey> = { missing: 'firewall.notLoadedHint', changed: 'firewall.tableChangedHint', outdated: 'firewall.tableOutdatedHint', unknown: 'firewall.tableUnknownHint' };
  function restrictedText(r: any): string {
    const v = { port: r.port, sources: r.sources.join(', '), family: r.family === 'ipv6' ? 'IPv6' : 'IPv4' };
    if (r.family) return t(r.sources.length ? 'firewall.restrictedFamily' : 'firewall.restrictedFamilyNone', v);
    return t(r.sources.length ? 'firewall.restricted' : 'firewall.restrictedNone', v);
  }
  async function addRule(e: Event) {
    e.preventDefault(); error = '';
    try {
      const r: any = await api('/firewall/rules', { method: 'POST', json: rule });
      rule.port = ''; rule.source = ''; rule.comment = '';
      await load();
      // Allow с источником проверяются раньше всех deny: новый deny, часть
      // которого такой allow пропускает, или новый allow, пропускающий часть
      // deny, говорят об этом сразу.
      let note = '';
      if (r?.source) {
        const own = excepted.get(r.id);
        const denies = (fw?.excepted ?? []).filter((e: any) => e.allows.includes(r.id)).map((e: any) => '#' + e.id).join(', ');
        note = own ? t('firewall.exceptedNote', { ids: own }) : denies ? t('firewall.exceptedAllow', { ids: denies }) : '';
      }
      notify(t('firewall.ruleAdded', { id: r?.id ?? '' }) + (note ? '. ' + note : ''));
    } catch (e) { fail(e); }
  }
  async function rm(id: number) { try { await api(`/firewall/rules/${id}`, { method: 'DELETE' }); await load(); } catch (e) { fail(e); } }
  const askDisable = (): Ask => ({
    title: t('firewall.askDisableTitle'),
    note: t('firewall.askDisableNote'),
    danger: true, action: t('firewall.disable'),
    run: () => act('disable')
  });
  const askRule = (r: any): Ask => ({
    title: t('firewall.askRuleTitle'),
    note: t(r.source ? 'firewall.askRuleNoteSource' : 'firewall.askRuleNote', { kind: t(r.kind === 'allow' ? 'firewall.ruleAllow' : 'firewall.ruleDeny'), proto: r.proto, port: r.port || t('firewall.anyPort'), source: r.source || '' }),
    danger: true, action: t('common.delete'),
    run: () => rm(r.id)
  });
  const askUnban = (ip: string): Ask => ({
    title: t('firewall.askUnbanTitle', { ip }),
    note: t('firewall.askUnbanNote'),
    action: t('firewall.unban'),
    run: () => doBan('unban', ip)
  });
  async function doBan(a: string, ip: string) {
    if (!ip) return; error = '';
    try {
      const st: any = await api(`/firewall/${a}`, { method: 'POST', json: { ip } });
      fw = st; ban = '';
      // Адрес — в том виде, в каком его хранит и сравнивает API, как у mp.
      // Бан — deny без порта с этим источником (0.9.13 хранил его как
      // набрали), новый или прежний, а не правило, которое появилось в
      // списке: его мог добавить и другой администратор.
      const src = a === 'ban' ? canonicalAddr(ip) : null;
      const banRule = src ? (st.rules ?? []).find((r: any) => r.kind === 'deny' && !r.port && canonicalAddr(r.source ?? '') === src) : null;
      const notes = [`${ip}: ${done(a)}`];
      // Доверие — это ignoreip fail2ban: ручной бан адрес всё равно блокирует.
      if (src && (st.trusted ?? []).includes(src)) notes.push(t('firewall.bannedTrusted'));
      const ids = banRule ? exceptedIn(st).get(banRule.id) : '';
      if (ids) notes.push(t('firewall.exceptedNote', { ids }));
      notify(notes.join('. '));
    } catch (e) { fail(e); }
  }
  let trustIP = $state('');
  async function doTrust(action: 'trust' | 'untrust', ip: string) { if (!ip) return; error = ''; try { fw = await api('/firewall/' + action, { method: 'POST', json: { ip } }); trustIP = ''; notify(t(action === 'trust' ? 'firewall.trusted' : 'firewall.untrusted')); } catch (e) { fail(e); } }
  async function installF2b() { try { const r: any = await api('/stack/install', { method: 'POST', json: { component: 'fail2ban' } }); job = r.job_id; } catch (e) { fail(e); } }
</script>

<PageHead title="Firewall" sub={fw ? (fw.enabled ? t('firewall.sub', { ssh: fw.ssh_ports.join(','), panel: fw.panel_port }) + (alsoOpen ? ' · ' + t('firewall.alsoOpen', { list: alsoOpen }) : '') : t('firewall.subOff')) : ''}>
  {#if fw}
    <span class="tag {fw.enabled ? 'tag-ok' : 'tag-warn'}"><span class="dot"></span>{fw.enabled ? t('firewall.enabled') : t('firewall.disabled')}</span>
    {#if tableTag[tableState]}<span class="tag {tableState === 'missing' ? 'tag-err' : 'tag-warn'}"><Icon name="alert" size={11} /> {t(tableTag[tableState])}</span>{/if}
    {#each fw.restricted ?? [] as r}<span class="tag tag-warn font-mono" title={t('firewall.orderHint')}>{restrictedText(r)}</span>{/each}
    {#if fw.enabled}<button class="btn" onclick={() => act('apply')}><Icon name="refresh" size={14} /> {t('firewall.applyBtn')}</button><button class="btn btn-danger" onclick={() => (ask = askDisable())}>{t('firewall.disableBtn')}</button>{:else}<button class="btn btn-primary" onclick={() => act('enable')}>{t('firewall.enableBtn')}</button>{/if}
  {/if}
</PageHead>
{#if error}<p class="text-danger text-sm mb-3">{error}</p>{/if}
{#if fw}
  {#if tableHint[tableState]}<p class="text-sm mb-3 flex items-start gap-1.5 {tableState === 'missing' ? 'text-danger' : 'text-muted'}"><Icon name="alert" size={15} class="shrink-0 mt-0.5" /> {t(tableHint[tableState])}</p>{/if}
  {#if !fw.enabled && !fw.firewalld}<p class="text-sm text-danger mb-3 flex items-start gap-1.5"><Icon name="alert" size={15} class="shrink-0 mt-0.5" /> {t('firewall.nothingFilters')}</p>{/if}
  {#if fw.ssh_ports_error}<p class="text-sm text-danger mb-3 flex items-start gap-1.5"><Icon name="alert" size={15} class="shrink-0 mt-0.5" /> {t(fw.ssh_ports.length ? 'firewall.sshPortsLast' : 'firewall.sshPortsNone', { error: fw.ssh_ports_error })}</p>{/if}
  {#if fw.firewalld}<p class="text-sm mb-3 flex items-start gap-1.5 {fw.enabled ? 'text-danger' : 'text-muted'}"><Icon name={fw.enabled ? 'alert' : 'shield'} size={15} class="shrink-0 mt-0.5" /> {t(fw.enabled ? 'firewall.firewalldToo' : 'firewall.firewalldOff', { what: firewalldWhat })}</p>{/if}
  {#if skipped.size}<p class="text-sm text-danger mb-3 flex items-start gap-1.5"><Icon name="alert" size={15} class="shrink-0 mt-0.5" /> {t('firewall.skippedHint', { ids: [...skipped.keys()].map((id) => '#' + id).join(', ') })}</p>{/if}
  <form class="card grid md:grid-cols-6 gap-3 items-end mb-4 rise" onsubmit={addRule}>
    <div><label class="label" for="k">{t('firewall.rule')}</label><select id="k" class="input" bind:value={rule.kind}><option value="allow">allow</option><option value="deny">deny</option></select></div>
    <div><label class="label" for="pr">{t('firewall.proto')}</label><select id="pr" class="input" bind:value={rule.proto} onchange={() => (protoTouched = true)}><option value="tcp">tcp</option><option value="udp">udp</option><option value="any">any</option></select></div>
    <div><label class="label" for="po">{t('firewall.port')}</label><input id="po" class="input font-mono" bind:value={rule.port} placeholder={t('firewall.portPlaceholder')} pattern={'\\d{1,5}(-\\d{1,5})?'} aria-invalid={portBad} title={t('firewall.portInvalid')} />{#if portBad}<p class="text-[11px] text-danger mt-1">{t('firewall.portInvalid')}</p>{/if}</div>
    <div><label class="label" for="s">{t('firewall.source')}</label><input id="s" class="input font-mono" bind:value={rule.source} placeholder="IP / CIDR" /></div>
    <div><label class="label" for="c">{t('firewall.comment')}</label><input id="c" class="input" bind:value={rule.comment} maxlength="120" /></div>
    <button class="btn btn-primary" disabled={ruleEmpty || portBad || ruleOpensAll} title={ruleEmpty ? t('firewall.needPortOrSource') : ruleOpensAll ? t('firewall.opensAll') : ''}><Icon name="plus" size={14} /> {t('common.add')}</button>
    <p class="md:col-span-6 text-xs text-muted m-0">{t('firewall.orderHint')}</p>
  </form>
  <div class="card overflow-x-auto p-0 mb-4 rise" style="--i:1">
    <table class="tbl"><thead><tr><th>ID</th><th>{t('firewall.colKind')}</th><th>Proto</th><th>{t('firewall.port')}</th><th>{t('firewall.source')}</th><th>{t('firewall.comment')}</th><th></th></tr></thead>
      <tbody>{#each fw.rules as r, i}<tr class="rise" style="--i:{i}"><td data-label="ID" class="text-muted">{r.id}</td><td data-label={t('firewall.colKind')}><span class="tag {r.kind === 'allow' ? 'tag-ok' : 'tag-err'}">{r.kind}</span></td><td data-label="Proto">{r.proto}</td><td data-label={t('firewall.port')} class="font-mono">{#if r.port}{r.port}{:else}<span class="text-muted">{t('firewall.anyPort')}</span>{/if}</td><td data-label={t('firewall.source')} class="font-mono">{#if r.source}{r.source}{:else}<span class="text-muted">{t('firewall.anySource')}</span>{/if}</td><td data-label={t('firewall.comment')} class="text-muted">{#if skipped.has(r.id)}<span class="tag tag-err" title={skipped.get(r.id)}><Icon name="alert" size={11} /> {t('firewall.skipped', { problem: skipped.get(r.id) ?? '' })}</span>{' '}{:else if excepted.has(r.id)}<span class="tag tag-warn" title={t('firewall.exceptedHint')}>{t('firewall.excepted', { ids: excepted.get(r.id) ?? '' })}</span>{' '}{/if}{r.comment}</td><td data-label="" class="text-right"><button class="btn btn-danger btn-sm" onclick={() => (ask = askRule(r))} title={t('common.delete')}><Icon name="trash" size={13} /></button></td></tr>{/each}
      {#if !fw.rules.length}<Empty text={t('firewall.noRules')} cols={7} />{/if}</tbody></table>
  </div>
  <div class="card rise" style="--i:2">
    <div class="flex flex-wrap items-center gap-3 mb-2"><span class="font-medium">fail2ban</span>
      {#if f2b}<span class="tag {f2b.running ? 'tag-ok' : 'tag-err'}">{f2b.running ? 'running' : 'stopped'}</span>{:else}<span class="tag tag-muted">{t('firewall.f2bAbsent')}</span><button class="btn btn-sm" onclick={installF2b}>{t('firewall.installF2b')}</button>{/if}
      <form class="ml-auto flex flex-wrap gap-2" onsubmit={(e) => { e.preventDefault(); doBan('ban', ban.trim()); }}>
        <input class="input w-48 font-mono" bind:value={ban} placeholder={t('firewall.banPlaceholder')} aria-label={t('firewall.banLabel')} />
        <button class="btn btn-danger btn-sm" disabled={!ban.trim()}>{t('firewall.banBtn')}</button>
        <button type="button" class="btn btn-sm" disabled={!ban.trim()} onclick={() => (ask = askUnban(ban.trim()))}>{t('firewall.unbanBtn')}</button>
      </form>
    </div>
    <p class="text-xs text-muted mb-3">{t('firewall.banNote')}</p>
    {#if f2b}
      <table class="tbl"><thead><tr><th>Jail</th><th>{t('firewall.colNow')}</th><th>{t('firewall.colTotal')}</th><th>{t('firewall.colIps')}</th></tr></thead><tbody>
        {#each f2b.jails as j}<tr><td data-label="Jail" class="font-mono">{j.name}</td><td data-label={t('firewall.colNow')} class="tabular-nums">{j.banned}</td><td data-label={t('firewall.colTotal')} class="tabular-nums">{j.total}</td><td data-label={t('firewall.colIps')} class="font-mono text-xs">{#each j.ips || [] as ip}<button class="tag tag-err mr-1 mb-1 hover:bg-danger hover:text-white transition-colors" onclick={() => (ask = askUnban(ip))} title={t('firewall.unbanTitle')}>{ip} ✕</button>{/each}</td></tr>{/each}
        {#if !f2b.jails.length}<Empty text={f2b.running ? t('firewall.noJails') : t('firewall.f2bStopped')} cols={4} />{/if}
      </tbody></table>
    {/if}
    <div class="mt-4 pt-3 border-t border-line">
      <div class="flex flex-wrap items-center gap-2 mb-2"><span class="text-sm font-medium">{t('firewall.trustTitle')}</span>
        {#each trusted as ip}<span class="tag tag-ok font-mono">{ip} <button class="ml-1" onclick={() => doTrust('untrust', ip)} title={t('firewall.untrustBtn')} aria-label="{t('firewall.untrustBtn')} {ip}">×</button></span>{/each}
        {#if !trusted.length}<span class="text-xs text-muted">{t('firewall.trustNone')}</span>{/if}
        <form class="ml-auto flex gap-2" onsubmit={(e) => { e.preventDefault(); doTrust('trust', trustIP.trim()); }}><input class="input w-48 font-mono" bind:value={trustIP} placeholder={t('firewall.trustPlaceholder')} aria-label={t('firewall.trustTitle')} /><button class="btn btn-sm" disabled={!trustIP.trim()}>{t('firewall.trustBtn')}</button></form>
      </div>
      <p class="text-xs text-muted">{t('firewall.trustNote')}{#if !f2b}{' ' + t('firewall.trustPending')}{/if}</p>
    </div>
  </div>
  {#if job}<div class="mt-4"><JobLog jobId={job} onfinish={() => load()} /></div>{/if}
{/if}

<Confirm bind:ask />
