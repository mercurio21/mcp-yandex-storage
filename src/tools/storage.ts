import { z } from 'zod';
import { tool } from '../tool.ts';
import { guardedGet, sniff, assertPublicHttps } from '../net.ts';
import { encodeKey, publicUrl, xmlAll, xmlText, StorageError, type StorageClient } from '../storage.ts';

export const TEXT_LIMIT = 1_000_000;
export const FILE_LIMIT = 3_000_000; // Cloud Functions cap request/response bodies at ~3.5 MB

const bucket = z.string().min(3).describe('Имя бакета, например absolut-master-avito-b1gskspg2dlc (список своих: storage_buckets_list)');
const key = z.string().min(1).describe('Ключ объекта = путь внутри бакета без ведущего «/», например photos/vodostok-1.jpg');

const KIND_BY_SNIFF: Record<string, string> = { jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp', pdf: 'application/pdf', xml: 'application/xml' };
const KIND_BY_EXT: Record<string, string> = { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp', xml: 'application/xml', txt: 'text/plain; charset=utf-8', json: 'application/json', csv: 'text/csv; charset=utf-8', pdf: 'application/pdf' };

export function contentTypeFor(k: string, sniffed: string, given?: string): string {
  if (given) return given;
  if (KIND_BY_SNIFF[sniffed] && sniffed !== 'xml') return KIND_BY_SNIFF[sniffed];
  const ext = k.split('.').pop()?.toLowerCase() ?? '';
  return KIND_BY_EXT[ext] ?? KIND_BY_SNIFF[sniffed] ?? 'application/octet-stream';
}

type Expect = 'image' | 'xml' | 'any';
const expect = z.enum(['image', 'xml', 'any']).default('any').describe('Что должно оказаться внутри. «image» и «xml» отклоняют HTML-страницу (типичная беда ссылок Google Диска / Авито: вместо файла приходит страница входа). Для фото и XML Автозагрузки Авито ставь image / xml');

export function checkExpectation(e: Expect, sniffed: string): string | undefined {
  if (sniffed === 'html' && e !== 'any') return 'Вместо файла пришла HTML-страница (вход, капча или ссылка на просмотр). Ссылка не отдаёт сам файл — загрузка отменена.';
  if (e === 'image' && !['jpeg', 'png', 'gif', 'webp'].includes(sniffed)) return `Ожидалось изображение, а по содержимому это «${sniffed}». Загрузка отменена.`;
  if (e === 'xml' && sniffed !== 'xml') return `Ожидался XML, а по содержимому это «${sniffed}». Загрузка отменена.`;
  return undefined;
}

/** Fetch the public URL with NO credentials: what Avito (or anyone) will actually get. */
export async function verifyPublic(s3: StorageClient, url: string) {
  try {
    const r = await guardedGet(url, s3.deps, { maxBytes: 64 * 1024, timeoutMs: 15_000 });
    const sn = sniff(r.body);
    return { status: r.status, content_type: r.headers.get('content-type'), content_looks_like: sn, ok: r.status === 200 && sn !== 'html' };
  } catch (e) {
    return { status: 0, error: e instanceof Error ? e.message : String(e), ok: false };
  }
}

async function put(s3: StorageClient, b: string, k: string, body: Uint8Array | string, ct: string, isPublic: boolean) {
  await s3.request('PUT', `/${b}/${encodeKey(k)}`, { headers: { 'content-type': ct, ...(isPublic ? { 'x-amz-acl': 'public-read' } : {}) }, body, write: true });
  const url = publicUrl(b, k);
  if (!isPublic) return { stored: true, bucket: b, key: k, public: false, content_type: ct };
  const check = await verifyPublic(s3, url);
  return {
    stored: true, bucket: b, key: k, public: true, content_type: ct, url, anonymous_check: check,
    note: check.ok ? 'Ссылка проверена без авторизации: отдаёт файл.' : 'Объект записан, но анонимная проверка НЕ прошла: не отдавай ссылку Авито, пока не станет ok (смотри status).',
  };
}

const publicFlag = z.boolean().default(true).describe('true — объект читает любой по ссылке (нужно Авито). false — приватный');

export const bucketTools = [
  tool({
    name: 'storage_buckets_list', title: 'Мои бакеты', kind: 'read',
    description: 'Бакеты Object Storage, доступные сервисному аккаунту. Начни с него, если не знаешь имя бакета. Создать бакет — yandex_toolkit bucket_create.',
    input: {},
    run: async (_a, s3) => {
      const r = await s3.request('GET', '/');
      return { buckets: xmlAll(r.text, 'Bucket').map((x) => ({ name: xmlText(x, 'Name'), created: xmlText(x, 'CreationDate') })) };
    },
  }),
  tool({
    name: 'storage_bucket_access', title: 'Доступ к бакету целиком', kind: 'write',
    description: 'Общий доступ к бакету. «private» — закрыть список и настройки (рекомендуется: файлы открываются по одному через storage_set_public или public=true при загрузке). «public-read» — любой сможет ВИДЕТЬ список всех объектов, ставь только осознанно.',
    input: { bucket, acl: z.enum(['private', 'public-read']) },
    run: async (a, s3) => {
      await s3.request('PUT', `/${a.bucket}`, { query: { acl: '' }, headers: { 'x-amz-acl': a.acl }, write: true });
      return { bucket: a.bucket, acl: a.acl };
    },
  }),
];

export const objectTools = [
  tool({
    name: 'storage_publish_from_url', title: 'Опубликовать файл по ссылке', kind: 'write',
    description: 'ГЛАВНЫЙ инструмент, когда нужна публичная ссылка на файл (фото и XML для Автозагрузки Авито и т.п.). Скачивает файл с https-ссылки, проверяет по содержимому, что это не HTML-страница, кладёт в бакет с публичным чтением и сразу проверяет итоговую ссылку без авторизации. Верни пользователю поле url. До 3 МБ на файл; для большего — частями или через другой путь.',
    input: { bucket, key, url: z.string().describe('https-ссылка на исходный файл'), expect, public: publicFlag, content_type: z.string().optional().describe('Если не указан — определяется по содержимому и расширению') },
    run: async (a, s3) => {
      const r = await guardedGet(a.url, s3.deps, { maxBytes: FILE_LIMIT });
      if (r.truncated) throw new StorageError(`Файл больше ${FILE_LIMIT / 1_000_000} МБ — через MCP не загрузить. Сожми или режь. Ничего не записано.`, 413);
      if (r.status >= 400) throw new StorageError(`Источник ответил ${r.status}${r.status === 429 ? ' (лимит запросов у источника: подожди и повтори; Авито-ссылки так же режут)' : r.status === 403 ? ' (доступ закрыт: источнику нужна авторизация или права)' : ''}. Ничего не записано.`, r.status);
      const sn = sniff(r.body);
      const bad = checkExpectation(a.expect, sn);
      if (bad) throw new StorageError(`${bad} Источник: ${r.finalUrl}, HTTP ${r.status}, content-type ${r.headers.get('content-type') ?? '—'}.`, 422);
      return put(s3, a.bucket, a.key, r.body, contentTypeFor(a.key, sn, a.content_type), a.public);
    },
  }),
  tool({
    name: 'storage_put_text', title: 'Записать текстовый файл', kind: 'write',
    description: 'Создать или перезаписать текстовый объект (XML для Автозагрузки, CSV, JSON). До ~1 МБ. По умолчанию публичный; после записи ссылка проверяется без авторизации. Для XML указывай key с расширением .xml.',
    input: { bucket, key, text: z.string(), content_type: z.string().optional().describe('По умолчанию по расширению (.xml → application/xml)'), public: publicFlag },
    run: async (a, s3) => {
      const body = new TextEncoder().encode(a.text);
      if (body.length > TEXT_LIMIT) throw new StorageError(`Текст ${body.length} байт больше лимита ${TEXT_LIMIT}. Ничего не записано: используй storage_publish_from_url.`, 413);
      return put(s3, a.bucket, a.key, body, contentTypeFor(a.key, 'unknown', a.content_type), a.public);
    },
  }),
  tool({
    name: 'storage_put_base64', title: 'Записать файл из base64', kind: 'write',
    description: 'Создать объект из base64 (небольшие картинки, до ~2 МБ в исходном виде). Если файл доступен по ссылке — лучше storage_publish_from_url. Содержимое проверяется так же: HTML вместо картинки отклоняется при expect=image.',
    input: { bucket, key, data_base64: z.string(), expect, content_type: z.string().optional(), public: publicFlag },
    run: async (a, s3) => {
      const bytes = Uint8Array.from(atob(a.data_base64.replace(/\s+/g, '')), (c) => c.charCodeAt(0));
      if (bytes.length > 2_500_000) throw new StorageError('Файл больше 2,5 МБ. Ничего не записано.', 413);
      const sn = sniff(bytes);
      const bad = checkExpectation(a.expect, sn);
      if (bad) throw new StorageError(bad, 422);
      return put(s3, a.bucket, a.key, bytes, contentTypeFor(a.key, sn, a.content_type), a.public);
    },
  }),
  tool({
    name: 'storage_list', title: 'Объекты в бакете', kind: 'read',
    description: 'Список объектов (по 100). Для следующей страницы передай next_token из прошлого ответа.',
    input: { bucket, prefix: z.string().optional().describe('Только ключи с этим началом, например photos/'), limit: z.number().int().min(1).max(1000).optional(), next_token: z.string().optional() },
    run: async (a, s3) => {
      const r = await s3.request('GET', `/${a.bucket}`, { query: { 'list-type': 2, prefix: a.prefix, 'max-keys': a.limit ?? 100, 'continuation-token': a.next_token } });
      const items = xmlAll(r.text, 'Contents').map((c) => {
        const k = xmlText(c, 'Key')!;
        return { key: k, size: Number(xmlText(c, 'Size')), modified: xmlText(c, 'LastModified'), url_if_public: publicUrl(a.bucket, k) };
      });
      return { count: items.length, truncated: xmlText(r.text, 'IsTruncated') === 'true', next_token: xmlText(r.text, 'NextContinuationToken'), items };
    },
  }),
  tool({
    name: 'storage_head', title: 'Сведения об объекте', kind: 'read',
    description: 'Размер, тип, дата объекта и открыт ли он всем (по анонимному запросу). Нет объекта — ошибка «такого объекта нет».',
    input: { bucket, key },
    run: async (a, s3) => {
      const r = await s3.request('HEAD', `/${a.bucket}/${encodeKey(a.key)}`);
      const url = publicUrl(a.bucket, a.key);
      return { bucket: a.bucket, key: a.key, size: Number(r.headers.get('content-length')), content_type: r.headers.get('content-type'), modified: r.headers.get('last-modified'), url_if_public: url, anonymous_check: await verifyPublic(s3, url) };
    },
  }),
  tool({
    name: 'storage_get_text', title: 'Прочитать текстовый объект', kind: 'read',
    description: 'Содержимое текстового объекта (XML, CSV, JSON), до ~1 МБ. Бинарные файлы не читает.',
    input: { bucket, key },
    run: async (a, s3) => {
      const r = await s3.request('GET', `/${a.bucket}/${encodeKey(a.key)}`);
      if (r.bytes.length > TEXT_LIMIT) throw new StorageError(`Объект ${r.bytes.length} байт, больше лимита ${TEXT_LIMIT}: читать нельзя.`, 413);
      if (!['xml', 'unknown'].includes(sniff(r.bytes))) throw new StorageError('Это бинарный файл (картинка/PDF), как текст не читается.', 415);
      return r.text;
    },
  }),
  tool({
    name: 'storage_set_public', title: 'Открыть или закрыть объект', kind: 'write',
    description: 'Включить или выключить публичное чтение одного объекта (ссылка начинает/перестаёт отдавать файл). После включения проверяет ссылку без авторизации.',
    input: { bucket, key, public: z.boolean() },
    run: async (a, s3) => {
      await s3.request('PUT', `/${a.bucket}/${encodeKey(a.key)}`, { query: { acl: '' }, headers: { 'x-amz-acl': a.public ? 'public-read' : 'private' }, write: true });
      const url = publicUrl(a.bucket, a.key);
      return a.public ? { key: a.key, public: true, url, anonymous_check: await verifyPublic(s3, url) } : { key: a.key, public: false };
    },
  }),
  tool({
    name: 'storage_delete', title: 'Удалить объект', kind: 'destructive',
    description: 'Удалить объект из бакета (корзины нет, версионирования по умолчанию нет — не вернуть). Только по просьбе пользователя. Удаление несуществующего объекта не ошибка.',
    input: { bucket, key },
    run: async (a, s3) => { await s3.request('DELETE', `/${a.bucket}/${encodeKey(a.key)}`, { write: true }); return { deleted: true, key: a.key }; },
  }),
];

export const checkTools = [
  tool({
    name: 'storage_check_url', title: 'Проверить ссылку как чужой', kind: 'read',
    description: 'Открывает ЛЮБУЮ https-ссылку без авторизации и говорит, что там на самом деле: статус, тип, определение по содержимому (jpeg/png/xml/html…), размер. Используй перед тем, как отдавать ссылку Авито: «html» или 403/429 значит, Авито файл не получит.',
    input: { url: z.string() },
    run: async (a, s3) => {
      await assertPublicHttps(a.url, s3.deps.lookup);
      const r = await guardedGet(a.url, s3.deps, { maxBytes: 64 * 1024, timeoutMs: 15_000 });
      const sn = sniff(r.body);
      return { status: r.status, final_url: r.finalUrl, content_type: r.headers.get('content-type'), content_length: r.headers.get('content-length'), content_looks_like: sn, ok_for_avito: r.status === 200 && sn !== 'html' && sn !== 'unknown', hint: r.status === 429 ? 'Лимит запросов источника — Авито так же получит 429. Положи файл в свой бакет.' : r.status === 403 ? 'Доступ закрыт — Авито файл не получит.' : sn === 'html' ? 'Вместо файла HTML-страница.' : undefined };
    },
  }),
];

export const ALL = [...bucketTools, ...objectTools, ...checkTools];
