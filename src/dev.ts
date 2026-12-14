// Local run: node src/dev.ts → http://127.0.0.1:8787/mcp
import { createServer } from 'node:http';
import { handleMcp } from './server.ts';

const port = Number(process.env.PORT ?? 8787);
createServer(async (req, res) => {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers.set(k, v);
  const r = await handleMcp(new Request(`http://127.0.0.1:${port}${req.url}`, {
    method: req.method, headers, body: req.method === 'GET' ? undefined : Buffer.concat(chunks),
  }));
  res.writeHead(r.status, Object.fromEntries(r.headers));
  res.end(await r.text());
}).listen(port, '127.0.0.1', () => console.log(JSON.stringify({ msg: 'listening', port })));
