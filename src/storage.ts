// Yandex Object Storage over plain S3 REST with an IAM token (header X-YaCloud-SubjectToken), so no static keys.
// The router exchanges the agent's service-account key for the IAM token and sends it as `Authorization: Bearer`.
// Error texts are written for the agent: it never sees HTTP headers.
import type { Lookup } from './net.ts';
import { defaultLookup } from './net.ts';

export const S3_BASE = 'https://storage.yandexcloud.net';
const TIMEOUT_MS = 30_000;

export class StorageError extends Error {
  readonly status: number;
  constructor(message: string, status: number) { super(message); this.status = status; }
}

export type Deps = { fetch: typeof fetch; lookup: Lookup };
export const defaultDeps = (): Deps => ({ fetch, lookup: defaultLookup });

export const encodeKey = (key: string): string => key.replace(/^\/+/, '').split('/').map(encodeURIComponent).join('/');
export const publicUrl = (bucket: string, key: string, base = S3_BASE): string => `${base}/${bucket}/${encodeKey(key)}`;

export function xmlTag(xml: string, tag: string): string | undefined {
  return new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`).exec(xml)?.[1];
}
export function xmlAll(xml: string, tag: string): string[] {
  return [...xml.matchAll(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`, 'g'))].map((m) => m[1]);
}
const unesc = (s: string) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
export const xmlText = (xml: string, tag: string) => { const v = xmlTag(xml, tag); return v === undefined ? undefined : unesc(v); };

/** S3 error code → what the agent should conclude. */
export function explain(status: number, code: string | undefined, msg: string | undefined, label: string, write: boolean): string {
  const raw = `${label}: ${status}${code ? ` ${code}` : ''}${msg ? ` — ${msg}` : ''}.`;
  const tail = write ? ' Запрос НЕ выполнен.' : '';
  if (code === 'NoSuchBucket') return `${raw} Бакета с таким именем нет (имена глобально уникальны; список своих — storage_buckets_list). Повтор не поможет.`;
  if (code === 'NoSuchKey' || (status === 404 && !code)) return `${raw} Такого объекта нет. Проверь ключ через storage_list.`;
  if (code === 'ExpiredToken' || code === 'InvalidToken' || status === 401) return `${raw} Токен Яндекс.Облака не принят или истёк. Если другие yandex_* инструменты работают, подключи storage заново; иначе ключ сервисного аккаунта отозван.${tail}`;
  if (status === 403) return `${raw} Нет прав: сервисному аккаунту нужна роль storage.editor (или storage.admin) на каталог бакета. Выдать: yandex_toolkit folder_accesses_update. Повтор без смены прав не поможет.${tail}`;
  if (status === 429 || code === 'SlowDown') return `${raw} Лимит запросов. Подожди 30–60 секунд и повтори.${tail}`;
  if (status >= 500) return write ? `${raw} Сбой на стороне Яндекса. Запись могла примениться: сначала проверь storage_head, потом повторяй.` : `${raw} Сбой на стороне Яндекса, повтор через минуту может помочь.`;
  return `${raw}${tail}`;
}

export class StorageClient {
  #token: string;
  deps: Deps;
  #base: string;
  constructor(token: string, deps: Deps = defaultDeps(), base = S3_BASE) {
    this.#token = token.trim().replace(/^(bearer)\s+/i, '');
    this.deps = deps;
    this.#base = base;
  }

  async request(method: string, path: string, opts: { query?: Record<string, string | number | undefined>; headers?: Record<string, string>; body?: Uint8Array | string; write?: boolean } = {}): Promise<{ status: number; headers: Headers; bytes: Uint8Array; text: string }> {
    const url = new URL(this.#base + path);
    for (const [k, v] of Object.entries(opts.query ?? {})) if (v !== undefined && v !== '') url.searchParams.set(k, String(v));
    const label = `${method} ${path || '/'}`;
    let res: Response;
    try {
      res = await this.deps.fetch(url.toString(), { method, headers: { 'x-yacloud-subjecttoken': this.#token, ...opts.headers }, body: opts.body as BodyInit | undefined, signal: AbortSignal.timeout(TIMEOUT_MS) });
    } catch (e) {
      const m = e instanceof Error && e.name === 'TimeoutError' ? 'таймаут' : 'сеть недоступна';
      throw new StorageError(`${label}: ${m}. ${opts.write ? 'Запись могла примениться: проверь storage_head перед повтором.' : 'Можно повторить через минуту.'}`, 0);
    }
    const bytes = new Uint8Array(await res.arrayBuffer());
    const text = method === 'HEAD' ? '' : new TextDecoder().decode(bytes.length > 2_000_000 ? bytes.slice(0, 2_000_000) : bytes);
    if (res.status >= 400) {
      const isXml = text.trimStart().startsWith('<');
      throw new StorageError(explain(res.status, isXml ? xmlText(text, 'Code') : undefined, isXml ? xmlText(text, 'Message') : undefined, label, !!opts.write), res.status);
    }
    return { status: res.status, headers: res.headers, bytes, text };
  }
}
