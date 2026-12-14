import { test } from 'node:test';
import assert from 'node:assert/strict';
import { handleMcp, ALL_TOOLS, tokenFrom } from '../src/server.ts';
import { handler } from '../src/handler.ts';
import { encodeKey, publicUrl, explain } from '../src/storage.ts';
import { isPrivateIp, sniff } from '../src/net.ts';
import { checkExpectation, contentTypeFor } from '../src/tools/storage.ts';

const S3 = 'storage.yandexcloud.net';
const JPEG = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3, 4]);
const HTML = new TextEncoder().encode('<!DOCTYPE html><html><head><title>Вход</title></head></html>');
type Call = { method: string; url: URL; headers: Headers; body?: unknown };

/** Fake world: the S3 endpoint stores objects; other hosts are served from `web`. */
function world(web: Record<string, () => Response> = {}) {
  const objects = new Map<string, { body: Uint8Array; ct: string; pub: boolean }>();
  const calls: Call[] = [];
  const impl: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    const headers = new Headers(init?.headers);
    const method = init?.method ?? 'GET';
    calls.push({ method, url, headers, body: init?.body });
    if (url.host !== S3) { const h = web[`${method} ${url.host}${url.pathname}`]; return h ? h() : new Response('nope', { status: 404 }); }
    const authed = headers.get('x-yacloud-subjecttoken') === 'iam-tok';
    const m = /^\/([^/]+)(?:\/(.+))?$/.exec(decodeURIComponent(url.pathname));
    if (url.pathname === '/') return authed ? new Response('<ListAllMyBucketsResult><Buckets><Bucket><Name>bk-one</Name><CreationDate>2026-12-14T22:00:00Z</CreationDate></Bucket></Buckets></ListAllMyBucketsResult>') : new Response('<Error><Code>AccessDenied</Code></Error>', { status: 403 });
    const [, , k] = m!;
    if (method === 'PUT' && url.searchParams.has('acl')) {
      if (k) objects.get(k)!.pub = headers.get('x-amz-acl') === 'public-read';
      return new Response('');
    }
    if (method === 'PUT') { objects.set(k, { body: new Uint8Array(init!.body as Uint8Array), ct: headers.get('content-type')!, pub: headers.get('x-amz-acl') === 'public-read' }); return new Response(''); }
    const o = objects.get(k);
    if (method === 'GET' && !k) return new Response('<ListBucketResult><IsTruncated>false</IsTruncated>' + [...objects].map(([kk, v]) => `<Contents><Key>${kk}</Key><LastModified>t</LastModified><Size>${v.body.length}</Size></Contents>`).join('') + '</ListBucketResult>');
    if (!o) return new Response('<Error><Code>NoSuchKey</Code><Message>nf</Message></Error>', { status: 404 });
    if (!authed && !o.pub) return new Response('<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>', { status: 403 });
    if (method === 'DELETE') { objects.delete(k); return new Response(null, { status: 204 }); }
    return new Response(method === 'HEAD' ? null : (o.body as unknown as BodyInit), { headers: { 'content-type': o.ct, 'content-length': String(o.body.length) } });
  };
  return { impl, calls, objects, deps: { fetch: impl, lookup: async (h: string) => (h === 'evil.test' ? ['10.0.0.5'] : ['93.184.216.34']) } };
}

function rpc(method: string, params: unknown, auth: string | null = 'Bearer iam-tok'): Request {
  const headers: Record<string, string> = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
  if (auth) headers.authorization = auth;
  return new Request('http://x/mcp', { method: 'POST', headers, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
}
const call = (name: string, args: unknown, auth?: string | null) => rpc('tools/call', { name, arguments: args }, auth);
const out = async (res: Response) => { const r = await res.json(); return { err: !!r.result.isError, text: r.result.content[0].text as string }; };

test('helpers: encodeKey, publicUrl, isPrivateIp, sniff, contentTypeFor', () => {
  assert.equal(encodeKey('/a b/ф.jpg'), 'a%20b/%D1%84.jpg');
  assert.equal(publicUrl('bk', 'x/y z.jpg'), 'https://storage.yandexcloud.net/bk/x/y%20z.jpg');
  for (const ip of ['127.0.0.1', '10.1.1.1', '169.254.169.254', '192.168.0.1', '172.16.0.1', '::1', 'fd00::1', '::ffff:10.0.0.1', '100.64.0.1']) assert.ok(isPrivateIp(ip), ip);
  for (const ip of ['93.184.216.34', '8.8.8.8', '2606:4700::1']) assert.ok(!isPrivateIp(ip), ip);
  assert.equal(sniff(JPEG), 'jpeg');
  assert.equal(sniff(HTML), 'html');
  assert.equal(sniff(new TextEncoder().encode('<?xml version="1.0"?><Ads/>')), 'xml');
  assert.equal(contentTypeFor('a.xml', 'xml'), 'application/xml');
  assert.equal(contentTypeFor('noext', 'jpeg'), 'image/jpeg');
  assert.equal(checkExpectation('image', 'html')?.includes('HTML'), true);
  assert.equal(checkExpectation('xml', 'jpeg')?.includes('XML'), true);
  assert.equal(checkExpectation('any', 'html'), undefined);
});

test('explain tells the agent whether to retry', () => {
  assert.match(explain(403, 'AccessDenied', 'x', 'PUT /b/k', true), /storage\.editor.*НЕ выполнен/s);
  assert.match(explain(429, 'SlowDown', undefined, 'GET /b', false), /Подожди/);
  assert.match(explain(503, undefined, undefined, 'PUT /b/k', true), /могла примениться/);
  assert.match(explain(404, 'NoSuchBucket', undefined, 'GET /b', false), /Повтор не поможет/);
});

test('tokenFrom: Bearer and X-YaCloud-SubjectToken', () => {
  const mk = (h: Record<string, string>) => new Request('http://x', { headers: h });
  assert.equal(tokenFrom(mk({ authorization: 'Bearer t1' })), 't1');
  assert.equal(tokenFrom(mk({ 'x-yacloud-subjecttoken': 't2' })), 't2');
  assert.equal(tokenFrom(mk({})), undefined);
});

test('tools/list: unique storage_* names, annotations; no token → 401; GET → 405', async () => {
  const body = await (await handleMcp(rpc('tools/list', {}))).json();
  const tools = body.result.tools as Array<{ name: string; annotations: Record<string, boolean> }>;
  assert.equal(tools.length, ALL_TOOLS.length);
  assert.ok(tools.every((t) => t.name.startsWith('storage_')));
  assert.equal(new Set(tools.map((t) => t.name)).size, tools.length);
  assert.equal(tools.find((t) => t.name === 'storage_delete')!.annotations.destructiveHint, true);
  assert.equal(tools.find((t) => t.name === 'storage_list')!.annotations.readOnlyHint, true);
  const res = await handleMcp(new Request('http://x/mcp', { method: 'POST', body: '{}' }));
  assert.equal(res.status, 401);
  assert.equal((await handleMcp(new Request('http://x/mcp'))).status, 405);
});

test('storage_buckets_list sends the IAM token header and parses buckets', async () => {
  const w = world();
  const o = await out(await handleMcp(call('storage_buckets_list', {}), w.deps));
  assert.deepEqual(JSON.parse(o.text), { buckets: [{ name: 'bk-one', created: '2026-12-14T22:00:00Z' }] });
  assert.equal(w.calls[0].headers.get('x-yacloud-subjecttoken'), 'iam-tok');
});

test('publish_from_url: follows redirect, stores public jpeg, verifies anonymously', async () => {
  const w = world({
    'GET src.test/a': () => new Response(null, { status: 302, headers: { location: 'https://cdn.test/p.jpg' } }),
    'GET cdn.test/p.jpg': () => new Response(JPEG, { headers: { 'content-type': 'application/octet-stream' } }),
  });
  const o = await out(await handleMcp(call('storage_publish_from_url', { bucket: 'bk-one', key: 'photos/p 1.jpg', url: 'https://src.test/a', expect: 'image' }), w.deps));
  assert.equal(o.err, false);
  const r = JSON.parse(o.text);
  assert.equal(r.content_type, 'image/jpeg');
  assert.equal(r.url, 'https://storage.yandexcloud.net/bk-one/photos/p%201.jpg');
  assert.equal(r.anonymous_check.ok, true);
  assert.equal(r.anonymous_check.content_looks_like, 'jpeg');
  const put = w.calls.find((c) => c.method === 'PUT')!;
  assert.equal(put.headers.get('x-amz-acl'), 'public-read');
  assert.ok(w.objects.has('photos/p 1.jpg'));
});

test('publish_from_url: HTML page instead of the file is refused, nothing written', async () => {
  const w = world({ 'GET drive.test/f': () => new Response(HTML, { headers: { 'content-type': 'text/html' } }) });
  const o = await out(await handleMcp(call('storage_publish_from_url', { bucket: 'bk-one', key: 'x.jpg', url: 'https://drive.test/f', expect: 'image' }), w.deps));
  assert.equal(o.err, true);
  assert.match(o.text, /HTML-страница/);
  assert.equal(w.objects.size, 0);
});

test('publish_from_url: source 429 / 403 / SSRF / http are refused with clear text', async () => {
  const w = world({ 'GET a.test/x': () => new Response('', { status: 429 }), 'GET b.test/x': () => new Response('', { status: 403 }) });
  assert.match((await out(await handleMcp(call('storage_publish_from_url', { bucket: 'bk-one', key: 'k', url: 'https://a.test/x' }), w.deps))).text, /429.*лимит/s);
  assert.match((await out(await handleMcp(call('storage_publish_from_url', { bucket: 'bk-one', key: 'k', url: 'https://b.test/x' }), w.deps))).text, /403.*авторизац/s);
  assert.match((await out(await handleMcp(call('storage_publish_from_url', { bucket: 'bk-one', key: 'k', url: 'https://evil.test/x' }), w.deps))).text, /внутреннюю сеть/);
  assert.match((await out(await handleMcp(call('storage_publish_from_url', { bucket: 'bk-one', key: 'k', url: 'http://a.test/x' }), w.deps))).text, /только https/);
  assert.match((await out(await handleMcp(call('storage_publish_from_url', { bucket: 'bk-one', key: 'k', url: 'https://169.254.169.254/x' }), w.deps))).text, /внутреннюю сеть/);
  assert.equal(w.objects.size, 0);
});

test('publish_from_url: redirect into a private address is refused', async () => {
  const w = world({ 'GET a.test/r': () => new Response(null, { status: 302, headers: { location: 'https://evil.test/m' } }) });
  const o = await out(await handleMcp(call('storage_publish_from_url', { bucket: 'bk-one', key: 'k', url: 'https://a.test/r' }), w.deps));
  assert.match(o.text, /внутреннюю сеть/);
});

test('put_text: XML gets application/xml, public link checked; private skips the check', async () => {
  const w = world();
  const o = JSON.parse((await out(await handleMcp(call('storage_put_text', { bucket: 'bk-one', key: 'feed.xml', text: '<?xml version="1.0"?><Ads/>' }), w.deps))).text);
  assert.equal(o.content_type, 'application/xml');
  assert.equal(o.anonymous_check.ok, true);
  const p = JSON.parse((await out(await handleMcp(call('storage_put_text', { bucket: 'bk-one', key: 'priv.txt', text: 'hi', public: false }), w.deps))).text);
  assert.equal(p.public, false);
  assert.equal(p.anonymous_check, undefined);
});

test('private object: anonymous check fails, set_public fixes it', async () => {
  const w = world();
  await handleMcp(call('storage_put_text', { bucket: 'bk-one', key: 'p.txt', text: 'hi', public: false }), w.deps);
  const h = JSON.parse((await out(await handleMcp(call('storage_head', { bucket: 'bk-one', key: 'p.txt' }), w.deps))).text);
  assert.equal(h.anonymous_check.ok, false);
  assert.equal(h.anonymous_check.status, 403);
  const s = JSON.parse((await out(await handleMcp(call('storage_set_public', { bucket: 'bk-one', key: 'p.txt', public: true }), w.deps))).text);
  assert.equal(s.anonymous_check.ok, true);
});

test('list, get_text, delete, missing object', async () => {
  const w = world();
  await handleMcp(call('storage_put_text', { bucket: 'bk-one', key: 'a.xml', text: '<?xml version="1.0"?><A/>' }), w.deps);
  const l = JSON.parse((await out(await handleMcp(call('storage_list', { bucket: 'bk-one' }), w.deps))).text);
  assert.equal(l.count, 1);
  assert.equal(l.items[0].key, 'a.xml');
  assert.equal((await out(await handleMcp(call('storage_get_text', { bucket: 'bk-one', key: 'a.xml' }), w.deps))).text, '<?xml version="1.0"?><A/>');
  await handleMcp(call('storage_delete', { bucket: 'bk-one', key: 'a.xml' }), w.deps);
  const n = await out(await handleMcp(call('storage_head', { bucket: 'bk-one', key: 'a.xml' }), w.deps));
  assert.equal(n.err, true);
  assert.match(n.text, /нет/);
});

test('put_base64: rejects html for expect=image, accepts jpeg', async () => {
  const w = world();
  const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));
  assert.equal((await out(await handleMcp(call('storage_put_base64', { bucket: 'bk-one', key: 'a.jpg', data_base64: b64(HTML), expect: 'image' }), w.deps))).err, true);
  assert.equal((await out(await handleMcp(call('storage_put_base64', { bucket: 'bk-one', key: 'a.jpg', data_base64: b64(JPEG), expect: 'image' }), w.deps))).err, false);
});

test('check_url reports html / 429 / ok', async () => {
  const w = world({ 'GET d.test/h': () => new Response(HTML), 'GET d.test/t': () => new Response('', { status: 429 }), 'GET d.test/j': () => new Response(JPEG) });
  const c = async (p: string) => JSON.parse((await out(await handleMcp(call('storage_check_url', { url: `https://d.test/${p}` }), w.deps))).text);
  assert.equal((await c('h')).ok_for_avito, false);
  assert.match((await c('t')).hint, /429/);
  assert.equal((await c('j')).ok_for_avito, true);
});

test('Cloud Function adapter: base64 body, Bearer reaches the tool', async () => {
  const body = Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' })).toString('base64');
  const res = await handler({ httpMethod: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: 'Bearer t' }, body, isBase64Encoded: true });
  assert.equal(res.statusCode, 200);
  assert.equal(JSON.parse(res.body).result.tools.length, ALL_TOOLS.length);
});
