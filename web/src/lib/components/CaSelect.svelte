<script lang="ts" module>
  // Where a certificate is ordered. Let's Encrypt and its test CA are built in;
  // GET /ssl/authorities lists the others, added with the keys of a
  // subscription. The last value stands for an ACME directory typed by hand:
  // no name of an authority has a colon.
  export type Authorities = { default: string; authorities: any[] };
  export const LETSENCRYPT = 'letsencrypt';
  export const STAGING = 'letsencrypt-staging';
  export const DIRECTORY = ':directory';
  export const noAuthorities = (): Authorities => ({ default: LETSENCRYPT, authorities: [] });
  // As the API picks it for an order that names none: a certificate stays where
  // it is renewed already, a new one goes to the default.
  export const caOf = (cas: Authorities, cert: any): string => (cert?.kind === 'acme' ? cert.ca || LETSENCRYPT : cas.default);
  // The ca of a request; the test CA and a directory have fields of their own there.
  export const caField = (ca: string): string | undefined => (ca === STAGING || ca === DIRECTORY ? undefined : ca);
  export const bySubscription = (cas: Authorities, ca: string): boolean => cas.authorities.some((a) => a.name === ca);
  // The contact of an order's account. With a subscription the account is there
  // already, with the contact it was added with, and the forms ask for none.
  export const contactFor = (cas: Authorities, ca: string, email: string): string | undefined => (bySubscription(cas, ca) ? undefined : email.trim() || undefined);
</script>

<script lang="ts">
  import { t } from '$lib/i18n/index.svelte';
  let { id, value = $bindable(), cas, directory = false }: { id: string; value: string; cas: Authorities; directory?: boolean } = $props();
  const host = (u: string) => { try { return new URL(u).host; } catch { return u; } };
</script>

<label class="label" for={id}>{t('ssl.ca')}</label>
<select {id} class="input" bind:value>
  <option value={LETSENCRYPT}>Let's Encrypt</option>
  {#each cas.authorities as a (a.name)}<option value={a.name}>{a.name} ({host(a.directory_url)})</option>{/each}
  <option value={STAGING}>{t('ssl.caStaging')}</option>
  {#if directory}<option value={DIRECTORY}>{t('ssl.caCustom')}</option>{/if}
</select>
