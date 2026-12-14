// Yandex Cloud Functions entrypoint (behind API Gateway, payload_format_version 1.0).
import { handleMcp } from './server.ts';

type YcEvent = {
  httpMethod: string;
  headers?: Record<string, string>;
  body?: string;
  isBase64Encoded?: boolean;
};

export async function handler(event: YcEvent): Promise<{ statusCode: number; headers: Record<string, string>; body: string }> {
  const headers = new Headers();
  for (const [k, v] of Object.entries(event.headers ?? {})) headers.set(k, v);
  const body = event.body ? (event.isBase64Encoded ? Buffer.from(event.body, 'base64') : event.body) : undefined;
  const method = event.httpMethod || 'POST';
  const req = new Request('https://mcp-yandex-storage.local/mcp', { method, headers, body: method === 'GET' || method === 'HEAD' ? undefined : body });
  const res = await handleMcp(req);
  return { statusCode: res.status, headers: Object.fromEntries(res.headers), body: await res.text() };
}
