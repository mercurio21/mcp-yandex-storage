// Outbound fetch of user-supplied URLs with SSRF guards: a Cloud Function can reach the metadata service
// (169.254.169.254) that hands out the function's own IAM token, so private/link-local targets are refused.
import { lookup as dnsLookup } from 'node:dns/promises';
import { isIP } from 'node:net';

export type Lookup = (host: string) => Promise<string[]>;
export const defaultLookup: Lookup = async (host) => (await dnsLookup(host, { all: true })).map((a) => a.address);

export class NetError extends Error {}

export function isPrivateIp(ip: string): boolean {
  const v4 = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip)?.[1] ?? (isIP(ip) === 4 ? ip : undefined);
  if (v4) {
    const [a, b] = v4.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  const s = ip.toLowerCase();
  return s === '::' || s === '::1' || s.startsWith('fc') || s.startsWith('fd') || s.startsWith('fe8') ||
    s.startsWith('fe9') || s.startsWith('fea') || s.startsWith('feb');
}

export async function assertPublicHttps(raw: string, lookup: Lookup): Promise<URL> {
  let u: URL;
  try { u = new URL(raw); } catch { throw new NetError(`«${raw}» не похоже на ссылку. Нужен полный адрес https://…`); }
  if (u.protocol !== 'https:') throw new NetError('Беру только https-ссылки (http и другие схемы запрещены).');
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host.endsWith('.internal') || host.endsWith('.local')) throw new NetError('Внутренние адреса запрещены.');
  const ips = isIP(host) ? [host] : await lookup(host).catch(() => { throw new NetError(`Не удалось найти адрес ${host}. Проверь ссылку.`); });
  if (!ips.length || ips.some(isPrivateIp)) throw new NetError('Адрес ведёт во внутреннюю сеть, это запрещено.');
  return u;
}

export type Fetched = { status: number; headers: Headers; body: Uint8Array; finalUrl: string; truncated: boolean };

/** GET with manual redirects (each hop re-checked) and a hard size cap. */
export async function guardedGet(raw: string, deps: { fetch: typeof fetch; lookup: Lookup }, opts: { maxBytes: number; headers?: Record<string, string>; timeoutMs?: number }): Promise<Fetched> {
  let url = raw;
  for (let hop = 0; hop < 6; hop++) {
    const u = await assertPublicHttps(url, deps.lookup);
    const res = await deps.fetch(u.toString(), { method: 'GET', redirect: 'manual', headers: opts.headers, signal: AbortSignal.timeout(opts.timeoutMs ?? 25_000) });
    if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
      url = new URL(res.headers.get('location')!, u).toString();
      await res.body?.cancel();
      continue;
    }
    const declared = Number(res.headers.get('content-length') ?? 0);
    if (declared > opts.maxBytes) { await res.body?.cancel(); return { status: res.status, headers: res.headers, body: new Uint8Array(0), finalUrl: url, truncated: true }; }
    const reader = res.body?.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0, truncated = false;
    while (reader) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > opts.maxBytes) { truncated = true; await reader.cancel(); break; }
      chunks.push(value);
    }
    const body = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
    let off = 0;
    for (const c of chunks) { body.set(c, off); off += c.length; }
    return { status: res.status, headers: res.headers, body, finalUrl: url, truncated };
  }
  throw new NetError('Слишком много перенаправлений (больше 5).');
}

/** What the bytes really are, whatever the server claims. */
export function sniff(b: Uint8Array): string {
  const s = (i: number, str: string) => str.split('').every((ch, k) => b[i + k] === ch.charCodeAt(0));
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'jpeg';
  if (b[0] === 0x89 && s(1, 'PNG')) return 'png';
  if (s(0, 'GIF8')) return 'gif';
  if (s(0, 'RIFF') && s(8, 'WEBP')) return 'webp';
  if (s(0, '%PDF')) return 'pdf';
  const head = new TextDecoder().decode(b.slice(0, 300)).trimStart().toLowerCase();
  if (head.startsWith('<!doctype html') || head.startsWith('<html') || head.includes('<head') ) return 'html';
  if (head.startsWith('<?xml') || head.startsWith('<')) return 'xml';
  return 'unknown';
}
