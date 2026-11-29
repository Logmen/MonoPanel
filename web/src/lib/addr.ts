// canonicalAddr writes an address or a network the way the API stores and
// compares them (normalizeSource in internal/api: Go's net.IP and net.IPNet
// String): IPv4 dotted, IPv6 in its shortest form (RFC 5952), an IPv4-mapped
// IPv6 address as IPv4, a network as its first address and prefix length.
// null for what the API would not take. The page compares what a person typed
// with the stored rules and the trusted list through it, as mp does.
export function canonicalAddr(v: string): string | null {
  v = v.trim();
  const slash = v.indexOf('/');
  if (slash < 0) {
    const ip = parseAddr(v);
    return ip ? ipString(ip) : null;
  }
  const ip = parseAddr(v.slice(0, slash));
  const mask = v.slice(slash + 1);
  if (!ip || !/^\d+$/.test(mask)) return null;
  const bits = Number(mask);
  if (bits > ip.length * 8) return null;
  const net = ip.map((b, i) => b & (0xff << (8 - Math.min(8, Math.max(0, bits - i * 8)))) & 0xff);
  // An IPv4-mapped network is written as IPv4, its length counted in IPv4.
  if (net.length === 16 && mapped(net)) return ipString(net) + '/' + (bits - 96);
  return ipString(net) + '/' + bits;
}

// mapped reports whether 16 bytes are an IPv4-mapped IPv6 address (::ffff:a.b.c.d).
function mapped(b: number[]): boolean {
  return b.slice(0, 10).every((x) => x === 0) && b[10] === 0xff && b[11] === 0xff;
}

// parseAddr is Go's netip.ParseAddr without zones: 4 bytes for IPv4, 16 for IPv6.
function parseAddr(s: string): number[] | null {
  const first = s.search(/[.:%]/);
  if (first < 0 || s[first] === '%') return null;
  return s[first] === '.' ? parse4(s) : parse6(s);
}

function parse4(s: string): number[] | null {
  const parts = s.split('.');
  if (parts.length !== 4 || parts.some((p) => !/^(0|[1-9]\d{0,2})$/.test(p) || Number(p) > 255)) return null;
  return parts.map(Number);
}

function parse6(s: string): number[] | null {
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const groups = (h: string, last: boolean): number[] | null => {
    if (h === '') return [];
    const out: number[] = [];
    const fields = h.split(':');
    for (const [i, f] of fields.entries()) {
      // An embedded IPv4 address replaces the last two fields.
      if (last && i === fields.length - 1 && f.includes('.')) {
        const v4 = parse4(f);
        if (!v4) return null;
        out.push(...v4);
      } else if (/^[0-9a-fA-F]{1,4}$/.test(f)) {
        const n = parseInt(f, 16);
        out.push(n >> 8, n & 0xff);
      } else return null;
    }
    return out;
  };
  const head = groups(halves[0], halves.length === 1);
  const tail = halves.length === 2 ? groups(halves[1], true) : [];
  if (!head || !tail) return null;
  if (halves.length === 1) return head.length === 16 ? head : null;
  // The :: stands for at least one field of zeros.
  if (head.length + tail.length > 14) return null;
  return [...head, ...new Array(16 - head.length - tail.length).fill(0), ...tail];
}

function ipString(b: number[]): string {
  if (b.length === 4) return b.join('.');
  if (mapped(b)) return b.slice(12).join('.');
  const words = Array.from({ length: 8 }, (_, i) => (b[2 * i] << 8) | b[2 * i + 1]);
  // The longest run of two or more zero fields, the first of equal ones, is ::.
  let start = -1, len = 0;
  for (let i = 0; i < 8; ) {
    let j = i;
    while (j < 8 && words[j] === 0) j++;
    if (j - i >= 2 && j - i > len) { start = i; len = j - i; }
    i = j > i ? j : i + 1;
  }
  const hex = (ws: number[]) => ws.map((w) => w.toString(16)).join(':');
  if (start < 0) return hex(words);
  return hex(words.slice(0, start)) + '::' + hex(words.slice(start + len));
}
