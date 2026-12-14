import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import type { ZodRawShape, z } from 'zod';
import { StorageError, type StorageClient } from './storage.ts';
import { NetError } from './net.ts';

export type Kind = 'read' | 'write' | 'destructive';

export type ToolDef<S extends ZodRawShape> = {
  name: string;
  title: string;
  description: string;
  kind: Kind;
  input: S;
  run: (args: z.infer<z.ZodObject<S>>, s3: StorageClient) => Promise<unknown>;
};

export function tool<S extends ZodRawShape>(def: ToolDef<S>): ToolDef<S> {
  return def;
}

export function asResult(value: unknown): CallToolResult {
  if (value && typeof value === 'object' && 'content' in value && Array.isArray((value as CallToolResult).content)) {
    return value as CallToolResult;
  }
  return { content: [{ type: 'text', text: typeof value === 'string' ? value : JSON.stringify(value, null, 1) }] };
}

export function errorResult(err: unknown): CallToolResult {
  const text = err instanceof StorageError || err instanceof NetError ? err.message : `Внутренняя ошибка MCP-сервера: ${String(err)}`;
  return { isError: true, content: [{ type: 'text', text }] };
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function register(server: McpServer, s3: StorageClient, defs: ToolDef<any>[]): void {
  for (const d of defs) {
    server.registerTool(d.name, {
      title: d.title,
      description: d.description,
      inputSchema: d.input,
      annotations: {
        title: d.title,
        readOnlyHint: d.kind === 'read',
        destructiveHint: d.kind === 'destructive',
        idempotentHint: d.kind === 'read',
        openWorldHint: true,
      },
    }, async (args: Record<string, unknown>) => {
      try {
        return asResult(await d.run(args, s3));
      } catch (err) {
        return errorResult(err);
      }
    });
  }
}
