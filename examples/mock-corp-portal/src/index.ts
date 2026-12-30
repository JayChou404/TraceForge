import crypto from 'node:crypto';
import http from 'node:http';

export interface MockTicket {
  id: string;
  title: string;
  description: string;
  status: 'open' | 'in_progress' | 'resolved';
  priority: 'low' | 'medium' | 'high';
  assignee: string;
  createdAt: string;
  _uiMeta: {
    renderTheme: string;
    layoutHash: string;
    badgeColor: string;
  };
  internalDebug: {
    shardId: string;
    traceBlob: string;
  };
}

export interface MockPortalHandle {
  baseUrl: string;
  port: number;
  hmacSecret: string;
  credentials: { username: string; password: string };
  getTickets(): MockTicket[];
  close(): Promise<void>;
}

const JWT_SECRET = 'novadesk-internal-jwt-signing-secret-2026';
export const DEFAULT_HMAC_SECRET = 'novadesk-frontend-hmac-secret-v1';

function signFakeJwt(payload: Record<string, unknown>, ttlSeconds: number): string {
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(
    JSON.stringify({ ...payload, iat: now, exp: now + ttlSeconds }),
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${header}.${body}`)
    .digest('base64url');
  return `${header}.${body}.${sig}`;
}

function verifyFakeJwt(token: string): { valid: boolean; expired: boolean; payload?: Record<string, unknown> } {
  const parts = token.split('.');
  if (parts.length !== 3) return { valid: false, expired: false };
  const expected = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${parts[0]}.${parts[1]}`)
    .digest('base64url');
  if (expected !== parts[2]) return { valid: false, expired: false };
  try {
    const payload = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8')) as {
      exp?: number;
    };
    const now = Math.floor(Date.now() / 1000);
    if (typeof payload.exp === 'number' && payload.exp < now) {
      return { valid: false, expired: true };
    }
    return { valid: true, expired: false, payload };
  } catch {
    return { valid: false, expired: false };
  }
}

function parseCookies(header?: string): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

function buildSpaHtml(hmacSecret: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>NovaDesk Enterprise Portal</title>
  <link rel="stylesheet" href="/assets/portal.css" />
</head>
<body>
  <h1>NovaDesk Corp Ticket Portal</h1>
  <section id="login-section">
    <input id="username" placeholder="Username" value="alice" />
    <input id="password" type="password" placeholder="Password" value="NovaPass2026!" />
    <button id="login-btn">Sign In</button>
  </section>
  <section id="app-section" style="display:none">
    <div id="user-banner"></div>
    <button id="load-tickets-btn">Load Tickets</button>
    <div id="tickets-list"></div>
    <div id="ticket-detail"></div>
    <form id="create-form">
      <input id="new-title" placeholder="Ticket title" />
      <input id="new-desc" placeholder="Description" />
      <button type="submit" id="create-btn">Create Ticket</button>
    </form>
  </section>
  <script>
    const HMAC_SECRET = ${JSON.stringify(hmacSecret)};
    let accessToken = '';
    let csrfToken = '';

    // Realistic noisy background telemetry & heartbeat
    fetch('/telemetry/beacon', { method: 'POST', headers: {'content-type':'application/json'}, body: JSON.stringify({ event: 'page_load' }) }).catch(() => {});
    fetch('/api/health/ping').catch(() => {});

    async function sha256Hex(text) {
      const data = new TextEncoder().encode(text);
      const digest = await crypto.subtle.digest('SHA-256', data);
      return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('');
    }

    async function hmacSha256Hex(secret, text) {
      const enc = new TextEncoder();
      const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      const sig = await crypto.subtle.sign('HMAC', key, enc.encode(text));
      return Array.from(new Uint8Array(sig)).map(b => b.toString(16).padStart(2, '0')).join('');
    }

    async function signedHeaders(method, path, bodyText) {
      const ts = String(Math.floor(Date.now() / 1000));
      const nonce = Math.random().toString(16).slice(2) + Date.now().toString(16);
      const bodyHash = await sha256Hex(bodyText || '');
      const canonical = method + ':' + path + ':' + ts + ':' + nonce + ':' + bodyHash;
      const sig = await hmacSha256Hex(HMAC_SECRET, canonical);
      return {
        'X-Corp-Timestamp': ts,
        'X-Corp-Nonce': nonce,
        'X-Corp-Signature': sig,
      };
    }

    document.getElementById('login-btn').addEventListener('click', async () => {
      const username = document.getElementById('username').value;
      const password = document.getElementById('password').value;
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json();
      accessToken = data.accessToken;
      csrfToken = data.csrfToken;
      document.getElementById('login-section').style.display = 'none';
      document.getElementById('app-section').style.display = 'block';
      const meRes = await fetch('/api/employees/me', {
        headers: { Authorization: 'Bearer ' + accessToken },
      });
      const me = await meRes.json();
      document.getElementById('user-banner').textContent = 'Signed in as ' + me.name;
      await loadTickets();
    });

    async function loadTickets() {
      const res = await fetch('/api/tickets?limit=10', {
        headers: { Authorization: 'Bearer ' + accessToken },
      });
      const data = await res.json();
      const container = document.getElementById('tickets-list');
      container.innerHTML = '';
      for (const t of data.items) {
        const btn = document.createElement('button');
        btn.className = 'ticket-item';
        btn.dataset.id = t.id;
        btn.textContent = t.id + ': ' + t.title;
        btn.addEventListener('click', () => inspectTicket(t.id));
        container.appendChild(btn);
      }
    }

    async function inspectTicket(id) {
      const [tRes, cRes] = await Promise.all([
        fetch('/api/tickets/' + id, { headers: { Authorization: 'Bearer ' + accessToken } }),
        fetch('/api/tickets/' + id + '/comments', { headers: { Authorization: 'Bearer ' + accessToken } }),
      ]);
      const ticket = await tRes.json();
      const comments = await cRes.json();
      document.getElementById('ticket-detail').textContent = ticket.title + ' (' + comments.comments.length + ' comments)';
    }

    document.getElementById('load-tickets-btn').addEventListener('click', loadTickets);

    document.getElementById('create-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const title = document.getElementById('new-title').value;
      const description = document.getElementById('new-desc').value;
      const bodyText = JSON.stringify({ title, description, priority: 'high' });
      const sigHeaders = await signedHeaders('POST', '/api/tickets', bodyText);
      const res = await fetch('/api/tickets', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          Authorization: 'Bearer ' + accessToken,
          'X-CSRF-Token': csrfToken,
          ...sigHeaders,
        },
        body: bodyText,
      });
      const created = await res.json();
      // Immediately exercise update and delete buttons/hooks in trace if requested
      window.__lastCreatedTicketId = created.id;
      await loadTickets();
    });

    window.__updateTicket = async (id, status) => {
      const bodyText = JSON.stringify({ status });
      const res = await fetch('/api/tickets/' + id, {
        method: 'PATCH',
        headers: {
          'content-type': 'application/json',
          Authorization: 'Bearer ' + accessToken,
          'X-CSRF-Token': csrfToken,
        },
        body: bodyText,
      });
      return res.json();
    };

    window.__deleteTicket = async (id) => {
      const path = '/api/tickets/' + id;
      const sigHeaders = await signedHeaders('DELETE', path, '');
      const res = await fetch(path, {
        method: 'DELETE',
        headers: {
          Authorization: 'Bearer ' + accessToken,
          'X-CSRF-Token': csrfToken,
          ...sigHeaders,
        },
      });
      return res.json();
    };
  </script>
</body>
</html>`;
}

export async function startMockCorpPortal(options?: {
  port?: number;
  jwtTtlSeconds?: number;
  hmacSecret?: string;
}): Promise<MockPortalHandle> {
  const jwtTtlSeconds = options?.jwtTtlSeconds ?? 600;
  const hmacSecret = options?.hmacSecret ?? DEFAULT_HMAC_SECRET;

  const validSessions = new Map<string, { username: string; csrfToken: string }>();
  const validRefreshTokens = new Map<string, string>();

  const tickets: MockTicket[] = [
    {
      id: 'TKT-1001',
      title: 'Provision VPN access for contractor',
      description: 'Need intranet VPN profile for new frontend engineer',
      status: 'open',
      priority: 'high',
      assignee: 'alice@novadesk.corp',
      createdAt: '2026-12-28T09:00:00Z',
      _uiMeta: { renderTheme: 'enterprise-dark', layoutHash: 'a8f19c', badgeColor: '#ef4444' },
      internalDebug: { shardId: 'ap-east-01', traceBlob: 'x'.repeat(240) },
    },
    {
      id: 'TKT-1002',
      title: 'Rotate staging database read-only replica cert',
      description: 'Certificate expires in 14 days',
      status: 'in_progress',
      priority: 'medium',
      assignee: 'bob@novadesk.corp',
      createdAt: '2026-12-29T11:30:00Z',
      _uiMeta: { renderTheme: 'enterprise-dark', layoutHash: 'b7e20d', badgeColor: '#f59e0b' },
      internalDebug: { shardId: 'ap-east-02', traceBlob: 'y'.repeat(240) },
    },
  ];

  const commentsByTicket = new Map<string, Array<{ id: string; author: string; body: string }>>([
    ['TKT-1001', [{ id: 'CMT-1', author: 'secops@novadesk.corp', body: 'Manager approval verified.' }]],
    ['TKT-1002', [{ id: 'CMT-2', author: 'dba@novadesk.corp', body: 'New CSR generated.' }]],
  ]);

  let nextTicketNum = 1003;

  const server = http.createServer((req, res) => {
    const method = (req.method ?? 'GET').toUpperCase();
    const parsedUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
    const pathname = parsedUrl.pathname;

    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const bodyText = Buffer.concat(chunks).toString('utf8');
      const sendJson = (status: number, data: unknown, extraHeaders?: Record<string, string | string[]>) => {
        res.writeHead(status, { 'content-type': 'application/json', ...(extraHeaders ?? {}) });
        res.end(JSON.stringify(data));
      };

      // Static & UI routes
      if (method === 'GET' && pathname === '/') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(buildSpaHtml(hmacSecret));
        return;
      }
      if (method === 'GET' && pathname === '/assets/portal.css') {
        res.writeHead(200, { 'content-type': 'text/css' });
        res.end('body { font-family: sans-serif; padding: 20px; }');
        return;
      }
      if (pathname === '/telemetry/beacon' || pathname === '/api/health/ping') {
        sendJson(200, { ok: true, noise: true });
        return;
      }

      // Auth: Login
      if (method === 'POST' && pathname === '/api/auth/login') {
        const body = JSON.parse(bodyText || '{}') as { username?: string; password?: string };
        if (body.username !== 'alice' || body.password !== 'NovaPass2026!') {
          sendJson(401, { error: 'Invalid credentials' });
          return;
        }
        const sid = `sid_${crypto.randomBytes(12).toString('hex')}`;
        const csrfToken = `csrf_${crypto.randomBytes(10).toString('hex')}`;
        const refreshToken = `rt_${crypto.randomBytes(16).toString('hex')}`;
        const accessToken = signFakeJwt({ sub: 'emp_alice', role: 'admin', sid }, jwtTtlSeconds);

        validSessions.set(sid, { username: 'alice', csrfToken });
        validRefreshTokens.set(refreshToken, sid);

        sendJson(
          200,
          {
            accessToken,
            refreshToken,
            csrfToken,
            user: { id: 'emp_alice', name: 'Alice Chen', email: 'alice@novadesk.corp', phone: '13800138000' },
          },
          {
            'Set-Cookie': [
              `nd_sid=${sid}; HttpOnly; Path=/`,
              `nd_csrf=${csrfToken}; Path=/`,
            ],
          },
        );
        return;
      }

      // Auth: Refresh
      if (method === 'POST' && pathname === '/api/auth/refresh') {
        const body = JSON.parse(bodyText || '{}') as { refreshToken?: string };
        const sid = body.refreshToken ? validRefreshTokens.get(body.refreshToken) : undefined;
        if (!sid) {
          sendJson(401, { error: 'Invalid refresh token' });
          return;
        }
        const newCsrf = `csrf_${crypto.randomBytes(10).toString('hex')}`;
        const session = validSessions.get(sid);
        if (session) session.csrfToken = newCsrf;
        const accessToken = signFakeJwt({ sub: 'emp_alice', role: 'admin', sid }, jwtTtlSeconds);
        sendJson(
          200,
          { accessToken, refreshToken: body.refreshToken, csrfToken: newCsrf },
          {
            'Set-Cookie': [
              `nd_sid=${sid}; HttpOnly; Path=/`,
              `nd_csrf=${newCsrf}; Path=/`,
            ],
          },
        );
        return;
      }

      // Enforce Bearer JWT + Session Cookie on all business APIs
      const authHeader = req.headers.authorization;
      const cookies = parseCookies(req.headers.cookie);
      const token = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
      const jwtCheck = verifyFakeJwt(token);
      const session = cookies.nd_sid ? validSessions.get(cookies.nd_sid) : undefined;

      if (!jwtCheck.valid || !session) {
        sendJson(401, { error: jwtCheck.expired ? 'JWT expired' : 'Unauthorized session or bearer token' });
        return;
      }

      // Enforce CSRF on all mutating endpoints
      if (method !== 'GET' && method !== 'HEAD') {
        const headerCsrf = String(req.headers['x-csrf-token'] ?? '');
        if (!headerCsrf || headerCsrf !== session.csrfToken) {
          sendJson(403, { error: 'Invalid or missing X-CSRF-Token' });
          return;
        }
      }

      // Helper to verify dynamic HMAC signature on high-sensitivity routes
      const verifyHmacSignature = (): boolean => {
        const ts = String(req.headers['x-corp-timestamp'] ?? '');
        const nonce = String(req.headers['x-corp-nonce'] ?? '');
        const sig = String(req.headers['x-corp-signature'] ?? '');
        if (!ts || !nonce || !sig) return false;
        const bodyHash = crypto.createHash('sha256').update(bodyText).digest('hex');
        const canonical = `${method}:${pathname}${parsedUrl.search}:${ts}:${nonce}:${bodyHash}`;
        const expected = crypto.createHmac('sha256', hmacSecret).update(canonical).digest('hex');
        return expected === sig;
      };

      // Business routes
      if (method === 'GET' && pathname === '/api/employees/me') {
        sendJson(200, {
          id: 'emp_alice',
          name: 'Alice Chen',
          department: 'Platform Engineering',
          email: 'alice@novadesk.corp',
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/tickets') {
        const limit = Number(parsedUrl.searchParams.get('limit') ?? 20);
        const statusFilter = parsedUrl.searchParams.get('status');
        const filtered = statusFilter ? tickets.filter((t) => t.status === statusFilter) : tickets;
        sendJson(200, {
          items: filtered.slice(0, limit),
          total: filtered.length,
          limit,
        });
        return;
      }

      const ticketCommentsMatch = pathname.match(/^\/api\/tickets\/([^/]+)\/comments$/);
      if (method === 'GET' && ticketCommentsMatch) {
        const id = ticketCommentsMatch[1]!;
        sendJson(200, { ticketId: id, comments: commentsByTicket.get(id) ?? [] });
        return;
      }

      const ticketByIdMatch = pathname.match(/^\/api\/tickets\/([^/]+)$/);
      if (method === 'GET' && ticketByIdMatch) {
        const ticket = tickets.find((t) => t.id === ticketByIdMatch[1]);
        if (!ticket) {
          sendJson(404, { error: 'Ticket not found' });
          return;
        }
        sendJson(200, ticket);
        return;
      }

      if (method === 'POST' && pathname === '/api/tickets') {
        if (!verifyHmacSignature()) {
          sendJson(403, { error: 'Invalid or missing X-Corp-Signature' });
          return;
        }
        const body = JSON.parse(bodyText || '{}') as Partial<MockTicket>;
        const created: MockTicket = {
          id: `TKT-${nextTicketNum++}`,
          title: body.title ?? 'Untitled ticket',
          description: body.description ?? '',
          status: 'open',
          priority: body.priority ?? 'medium',
          assignee: 'alice@novadesk.corp',
          createdAt: new Date().toISOString(),
          _uiMeta: { renderTheme: 'enterprise-dark', layoutHash: 'c9d31e', badgeColor: '#3b82f6' },
          internalDebug: { shardId: 'ap-east-01', traceBlob: 'z'.repeat(160) },
        };
        tickets.push(created);
        commentsByTicket.set(created.id, []);
        sendJson(201, created);
        return;
      }

      if (method === 'PATCH' && ticketByIdMatch) {
        const ticket = tickets.find((t) => t.id === ticketByIdMatch[1]);
        if (!ticket) {
          sendJson(404, { error: 'Ticket not found' });
          return;
        }
        const body = JSON.parse(bodyText || '{}') as Partial<MockTicket>;
        if (body.title) ticket.title = body.title;
        if (body.status) ticket.status = body.status;
        if (body.priority) ticket.priority = body.priority;
        sendJson(200, ticket);
        return;
      }

      if (method === 'DELETE' && ticketByIdMatch) {
        if (!verifyHmacSignature()) {
          sendJson(403, { error: 'Invalid or missing X-Corp-Signature' });
          return;
        }
        const idx = tickets.findIndex((t) => t.id === ticketByIdMatch[1]);
        if (idx === -1) {
          sendJson(404, { error: 'Ticket not found' });
          return;
        }
        const [removed] = tickets.splice(idx, 1);
        sendJson(200, { deleted: true, id: removed!.id });
        return;
      }

      sendJson(404, { error: `Unknown route ${method} ${pathname}` });
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options?.port ?? 0, '127.0.0.1', () => resolve());
  });

  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;

  return {
    baseUrl: `http://127.0.0.1:${port}`,
    port,
    hmacSecret,
    credentials: { username: 'alice', password: 'NovaPass2026!' },
    getTickets: () => [...tickets],
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
