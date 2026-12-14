import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import { StorageClient, defaultDeps, type Deps } from './storage.ts';
import { register } from './tool.ts';
import { ALL } from './tools/storage.ts';

export const ALL_TOOLS = ALL;

const INSTRUCTIONS = 'Yandex Object Storage (бакеты, файлы). ГЛАВНАЯ задача — получить публичную ссылку на файл, которую сможет скачать Авито или другой внешний сервис: ' +
  'storage_publish_from_url (файл по https-ссылке) или storage_put_text (XML/текст), в ответе поле url и anonymous_check — ссылка уже проверена без авторизации. ' +
  'Для фото и XML Автозагрузки ставь expect=image / expect=xml: HTML вместо файла отклоняется. Бакет создаёт yandex_toolkit bucket_create, потом закрой его целиком storage_bucket_access private: открывай только отдельные файлы. ' +
  'Не используй Google Диск и Яндекс Диск для ссылок Авито: они отдают страницу, а не файл. Удаление — только по просьбе. При ошибке читай её текст: там написано, можно ли повторить и чего не хватает.';

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

/** The router exchanges the service-account key for an IAM token and sends `Authorization: Bearer <iam>`. */
export function tokenFrom(req: Request): string | undefined {
  const h = (req.headers.get('x-yacloud-subjecttoken') ?? req.headers.get('authorization'))?.trim();
  if (!h) return undefined;
  const t = h.replace(/^bearer\s+/i, '').trim();
  return t || undefined;
}

export async function handleMcp(req: Request, deps: Deps = defaultDeps()): Promise<Response> {
  if (req.method !== 'POST') {
    return json(405, { jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed: stateless server, POST only' }, id: null });
  }
  const token = tokenFrom(req);
  if (!token) {
    return json(401, { jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Нет токена Яндекс.Облака: нужен Authorization: Bearer <IAM-токен> (роутер подставляет его из ключа сервисного аккаунта) или X-YaCloud-SubjectToken. Ключ сервисного аккаунта сохраняется на роутере в форме подключения.' } });
  }
  const server = new McpServer({ name: 'yandex-storage', version: '0.1.0' }, { instructions: INSTRUCTIONS });
  register(server, new StorageClient(token, deps), ALL_TOOLS);
  const transport = new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  await server.connect(transport);
  try {
    return await transport.handleRequest(req);
  } finally {
    await server.close();
  }
}
