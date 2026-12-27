// A line of the web console: how it is split into arguments, and how it is
// shown afterwards — in the echo and in the history, which stays in the
// browser's storage.

// The values of these flags are never shown: the panel passes them to the
// command on stdin and hides them in the audit log as well. The same list as
// consoleSecretFlags in internal/api/ops_console.go; a test there compares them.
const secretFlags = ['--password', '--current-password', '--admin-password', '--token', '--secret', '--eab-hmac-key', '--cred', '--env'];

// shell-like split: quotes group words, nothing else is interpreted
export function split(s: string): string[] {
  const out: string[] = []; let cur = ''; let q = ''; let has = false;
  for (const ch of s) {
    if (q) { if (ch === q) q = ''; else cur += ch; continue; }
    if (ch === '"' || ch === "'") { q = ch; has = true; continue; }
    if (/\s/.test(ch)) { if (cur || has) { out.push(cur); cur = ''; has = false; } continue; }
    cur += ch;
  }
  if (cur || has) out.push(cur);
  return out;
}

// An address without the password in it, a token given as the user name and
// parameters named like a secret (secrets.ShowURL does the same on the server).
function address(a: string): string {
  if (!a.includes('://')) return a;
  return a
    .replace(/(:\/\/[^/?#:]*:)[^/?#]+@/, '$1***@')
    .replace(/(https?:\/\/)[^/?#:]+:?@/i, '$1***@')
    .replace(/([?&][^=&#]*(?:token|secret|passw|pwd|key|sig|auth|cred)[^=&#]*=)[^&#]*/gi, '$1***');
}

export function masked(args: string[]): string {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    const eq = a.indexOf('=');
    if (eq > 0 && secretFlags.includes(a.slice(0, eq))) { out.push(a.slice(0, eq) + '=[redacted]'); continue; }
    const shown = address(a);
    out.push(/\s/.test(shown) || shown === '' ? JSON.stringify(shown) : shown);
    if (secretFlags.includes(a) && i + 1 < args.length) { out.push('[redacted]'); i++; }
  }
  return out.join(' ');
}

// A line kept by an earlier version of the panel, which hid less.
export function remasked(line: string): string {
  const m = masked(split(line));
  return m.includes('[redacted]') || m.includes('***') ? m : line;
}
