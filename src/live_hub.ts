import type { Env, EventKind, PersonaId, Tier } from './types';

export interface LiveHitFrame {
  type: 'hit';
  persona: PersonaId;
  sessionId: string;
  tier: Tier;
  score: number;
  eventKind: EventKind;
  path: string;
  mitre: string[];
  aiSummary?: string;
  ts: number;
}

export class ColdTrapLiveHub implements DurableObject {
  private readonly ctx: DurableObjectState;
  private readonly env: Env;

  constructor(ctx: DurableObjectState, env: Env) {
    this.ctx = ctx;
    this.env = env;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const method = request.method.toUpperCase();

    if (url.pathname === '/ws' && method === 'GET') {
      const upgrade = request.headers.get('Upgrade');
      if (!upgrade || upgrade.toLowerCase() !== 'websocket') {
        return new Response(
          JSON.stringify({ ok: false, error: 'upgrade_required' }),
          {
            status: 426,
            headers: {
              'Content-Type': 'application/json; charset=utf-8',
              'Cache-Control': 'no-store',
              Upgrade: 'websocket',
            },
          },
        );
      }

      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair) as [WebSocket, WebSocket];

      this.ctx.acceptWebSocket(server, ['ops']);

      try {
        server.send(
          JSON.stringify({
            type: 'connected',
            ts: Date.now(),
            clients: this.ctx.getWebSockets().length,
          }),
        );
      } catch {
        // Ignore initial hello send failure
      }

      return new Response(null, {
        status: 101,
        webSocket: client,
      });
    }

    if (url.pathname === '/broadcast' && method === 'POST') {
      let rawBody: string;
      try {
        const parsed = await request.json();
        if (!parsed || typeof parsed !== 'object') {
          return new Response(JSON.stringify({ ok: false, error: 'invalid_payload' }), {
            status: 400,
            headers: { 'Content-Type': 'application/json; charset=utf-8' },
          });
        }
        rawBody = JSON.stringify(parsed);
      } catch {
        return new Response(JSON.stringify({ ok: false, error: 'invalid_json' }), {
          status: 400,
          headers: { 'Content-Type': 'application/json; charset=utf-8' },
        });
      }

      const sockets = this.ctx.getWebSockets();
      let delivered = 0;
      for (const ws of sockets) {
        try {
          ws.send(rawBody);
          delivered += 1;
        } catch {
          try {
            ws.close(1011, 'send_failed');
          } catch {
            // Ignore close failure on dead socket
          }
        }
      }

      return new Response(JSON.stringify({ ok: true, delivered }), {
        status: 200,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
        },
      });
    }

    if (url.pathname === '/status' && method === 'GET') {
      return new Response(
        JSON.stringify({
          ok: true,
          clients: this.ctx.getWebSockets().length,
          hasEnv: Boolean(this.env),
        }),
        {
          status: 200,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store',
          },
        },
      );
    }

    return new Response(JSON.stringify({ ok: false, error: 'not_found' }), {
      status: 404,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      },
    });
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message !== 'string') return;
    const trimmed = message.trim();
    if (trimmed === 'ping') {
      try {
        ws.send(JSON.stringify({ type: 'pong', ts: Date.now() }));
      } catch {
        // Ignore
      }
      return;
    }
    try {
      const parsed = JSON.parse(trimmed) as { type?: string };
      if (parsed?.type === 'ping') {
        ws.send(JSON.stringify({ type: 'pong', ts: Date.now() }));
      }
    } catch {
      // Ignore non-JSON or unrecognized client messages; zero D1 reads
    }
  }

  async webSocketClose(
    ws: WebSocket,
    code: number,
    reason: string,
    _wasClean: boolean,
  ): Promise<void> {
    try {
      ws.close(code, reason);
    } catch {
      // Socket already closed
    }
  }

  async webSocketError(ws: WebSocket, _error: unknown): Promise<void> {
    try {
      ws.close(1011, 'websocket_error');
    } catch {
      // Socket already closed
    }
  }
}

export async function broadcastLiveHit(env: Env, frame: LiveHitFrame): Promise<void> {
  const hub = env.LIVE_HUB;
  if (!hub) return;
  try {
    const stub = hub.get(hub.idFromName('global'));
    await stub.fetch('https://live-hub.internal/broadcast', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(frame),
    });
  } catch (err) {
    console.error('broadcastLiveHit failed:', err);
  }
}
