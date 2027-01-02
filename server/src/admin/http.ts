import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import multipart from '@fastify/multipart';
import type { AdminService, AdminSessionContext } from './service.js';
import type { BackupService } from './backup.js';
import { federationKeyFingerprints, type FederationPeer } from '../federation/service.js';

const SESSION_COOKIE = 'tessera_admin';
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_ATTEMPTS = 5;

interface AdminAppDeps {
  readonly service: AdminService;
  readonly backup?: BackupService;
  readonly secureCookies?: boolean;
}

interface LoginAttempt {
  count: number;
  resetAt: number;
}

export function registerAdminRoutes(
  app: FastifyInstance,
  deps: AdminAppDeps,
): void {
  void app.register(multipart, {
    limits: { fileSize: 100 * 1024 * 1024, files: 1, fields: 8 },
  });

  app.addContentTypeParser(
    'application/x-www-form-urlencoded',
    { parseAs: 'string' },
    (_request, body, done) => {
      done(null, new URLSearchParams(body as string));
    },
  );

  const attempts = new Map<string, LoginAttempt>();
  const secureCookies = deps.secureCookies ?? true;

  const session = async (
    request: FastifyRequest,
  ): Promise<AdminSessionContext | undefined> => {
    const token = readCookie(request.headers.cookie, SESSION_COOKIE);
    if (token === undefined) return undefined;
    return deps.service.getSession(token);
  };

  const requireSession = async (
    request: FastifyRequest,
    reply: FastifyReply,
  ): Promise<AdminSessionContext | undefined> => {
    const context = await session(request);
    if (context === undefined) {
      reply.code(303).header('location', '/admin/login').send();
      return undefined;
    }
    return context;
  };

  app.get('/admin/login', async (request, reply) => {
    if ((await session(request)) !== undefined) {
      return reply.code(303).header('location', '/admin').send();
    }
    return html(reply, 200, page('Admin sign in', loginForm()));
  });

  app.post('/admin/login', async (request, reply) => {
    const form = formBody(request);
    const username = (form.get('username') ?? '').trim();
    const password = form.get('password') ?? '';
    const totp = (form.get('totp') ?? '').replace(/\s+/gu, '');
    const limitKey = `${request.ip}:${username}`;
    const now = Date.now();
    const attempt = attempts.get(limitKey);
    if (attempt !== undefined && attempt.resetAt > now && attempt.count >= LOGIN_MAX_ATTEMPTS) {
      return html(reply, 429, page('Admin sign in', loginForm('Too many attempts; try later.')));
    }
    try {
      const result = await deps.service.authenticate(username, password, totp);
      attempts.delete(limitKey);
      reply.header(
        'set-cookie',
        `${SESSION_COOKIE}=${result.sessionToken}; Path=/; HttpOnly; SameSite=Strict; ${
          secureCookies ? 'Secure; ' : ''
        }Max-Age=43200`,
      );
      return reply.code(303).header('location', '/admin').send();
    } catch {
      const current = attempt !== undefined && attempt.resetAt > now
        ? attempt
        : { count: 0, resetAt: now + LOGIN_WINDOW_MS };
      current.count += 1;
      attempts.set(limitKey, current);
      await deps.service.recordOperation('admin.login.failed', { username }, 'failure');
      return html(reply, 401, page('Admin sign in', loginForm('Invalid credentials.')));
    }
  });

  app.get('/admin', async (request, reply) => {
    const context = await requireSession(request, reply);
    if (context === undefined) return;
    return html(
      reply,
      200,
      page(
        'Admin',
        `<p>Signed in as <strong>${escapeHtml(context.username)}</strong>.</p>
${nav(context)}
<p>Organization-local administration. Use the links above to manage invitations,
users, devices and audit events. Push/SMS and federation controls are not yet
available in this pilot build.</p>`,
        context,
      ),
    );
  });

  app.post('/admin/logout', async (request, reply) => {
    const context = await requireSession(request, reply);
    if (context === undefined) return;
    const form = formBody(request);
    if (form.get('csrf') !== context.csrfToken) {
      return html(reply, 400, page('Bad request', '<p>Invalid CSRF token.</p>', context));
    }
    const token = readCookie(request.headers.cookie, SESSION_COOKIE);
    if (token !== undefined) await deps.service.logout(token);
    reply.header(
      'set-cookie',
      `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; ${
        secureCookies ? 'Secure; ' : ''
      }Max-Age=0`,
    );
    return reply.code(303).header('location', '/admin/login').send();
  });

  app.get('/admin/invites', async (request, reply) => {
    const context = await requireSession(request, reply);
    if (context === undefined) return;
    return html(reply, 200, page('Invitations', invitesPage(await deps.service.listInvites(), context), context));
  });

  app.post('/admin/invites', async (request, reply) => {
    const context = await requireSession(request, reply);
    if (context === undefined) return;
    const form = formBody(request);
    if (form.get('csrf') !== context.csrfToken) {
      return html(reply, 400, page('Bad request', '<p>Invalid CSRF token.</p>', context));
    }
    try {
      const invite = await deps.service.createInvite(form.get('localpart') ?? '');
      return html(
        reply,
        200,
        page(
          'Invitation created',
          `<p>Share this one-time code and localpart out of band. The code is shown only once.</p>
<p>Localpart: <code>${escapeHtml(invite.localpart)}</code> — the user's address is localpart@your-organization-domain.</p>
<p>Code: <code>${escapeHtml(invite.code)}</code></p>
<p>Expires: ${escapeHtml(formatDate(invite.expires_at))}</p>
<p><a href="/admin/invites">Back to invitations</a></p>`,
          context,
        ),
      );
    } catch {
      return html(
        reply,
        400,
        page(
          'Invitation not created',
          `<p>The localpart is invalid (3-32 lowercase ASCII characters; letters, digits, dot, underscore, dash; no leading/trailing separators).</p>
<p><a href="/admin/invites">Back</a></p>`,
          context,
        ),
      );
    }
  });

  app.get('/admin/users', async (request, reply) => {
    const context = await requireSession(request, reply);
    if (context === undefined) return;
    const [users, devices] = await Promise.all([
      deps.service.listUsers(),
      deps.service.listDevices(),
    ]);
    return html(reply, 200, page('Users and devices', usersPage(users, devices), context));
  });

  app.get('/admin/audit', async (request, reply) => {
    const context = await requireSession(request, reply);
    if (context === undefined) return;
    return html(reply, 200, page('Audit', auditPage(await deps.service.listAudit()), context));
  });

  app.get('/admin/federation', async (request, reply) => {
    const context = await requireSession(request, reply);
    if (context === undefined) return;
    return html(
      reply,
      200,
      page('Federation', federationPage(await deps.service.listFederationPeers(), context), context),
    );
  });

  app.post('/admin/federation', async (request, reply) => {
    const context = await requireSession(request, reply);
    if (context === undefined) return;
    const form = formBody(request);
    if (form.get('csrf') !== context.csrfToken) {
      return html(reply, 400, page('Bad request', '<p>Invalid CSRF token.</p>', context));
    }
    try {
      const peer = await deps.service.addFederationPeer(form.get('domain') ?? '');
      return html(
        reply,
        200,
        page(
          'Federation peer added',
          `<p>Discovered and allowed <code>${escapeHtml(peer.domain)}</code>.</p>
<p>Endpoint: <code>${escapeHtml(peer.endpoint)}</code></p>
<p><a href="/admin/federation">Back to federation</a></p>`,
          context,
        ),
      );
    } catch {
      return html(
        reply,
        400,
        page(
          'Federation discovery failed',
          `<p>The peer metadata could not be fetched or validated. Check the domain, HTTPS endpoint and metadata.</p>
<p><a href="/admin/federation">Back</a></p>`,
          context,
        ),
      );
    }
  });

  app.post('/admin/federation/remove', async (request, reply) => {
    const context = await requireSession(request, reply);
    if (context === undefined) return;
    const form = formBody(request);
    if (form.get('csrf') !== context.csrfToken) {
      return html(reply, 400, page('Bad request', '<p>Invalid CSRF token.</p>', context));
    }
    try {
      await deps.service.removeFederationPeer(form.get('domain') ?? '');
    } catch {
      return html(reply, 400, page('Federation peer not removed', '<p>Invalid peer.</p>', context));
    }
    return reply.code(303).header('location', '/admin/federation').send();
  });

  app.post('/admin/federation/rediscover', async (request, reply) => {
    const context = await requireSession(request, reply);
    if (context === undefined) return;
    const form = formBody(request);
    if (form.get('csrf') !== context.csrfToken) {
      return html(reply, 400, page('Bad request', '<p>Invalid CSRF token.</p>', context));
    }
    try {
      const peer = await deps.service.rediscoverFederationPeer(form.get('domain') ?? '');
      return html(
        reply,
        200,
        page(
          'Federation peer re-discovered',
          `<p>Refreshed endpoint and federation keys for <code>${escapeHtml(peer.domain)}</code>.</p>
<p>Keys: ${escapeHtml(federationKeyFingerprints(peer.server_keys).join('; '))}</p>
<p><a href="/admin/federation">Back to federation</a></p>`,
          context,
        ),
      );
    } catch {
      return html(
        reply,
        400,
        page(
          'Federation re-discovery failed',
          '<p>The existing peer metadata could not be refreshed. The previous key set was left in place.</p>',
          context,
        ),
      );
    }
  });

  app.post('/admin/federation/status', async (request, reply) => {
    const context = await requireSession(request, reply);
    if (context === undefined) return;
    const form = formBody(request);
    if (form.get('csrf') !== context.csrfToken) {
      return html(reply, 400, page('Bad request', '<p>Invalid CSRF token.</p>', context));
    }
    const domain = form.get('domain') ?? '';
    const allowed = form.get('action') === 'allow';
    try {
      await deps.service.setFederationPeerAllowed(domain, allowed);
    } catch {
      return html(reply, 400, page('Federation peer not updated', '<p>Invalid peer.</p>', context));
    }
    return reply.code(303).header('location', '/admin/federation').send();
  });

  app.get('/admin/security', async (request, reply) => {
    const context = await requireSession(request, reply);
    if (context === undefined) return;
    return html(
      reply,
      200,
      page(
        'Security',
        `<p>Change the signed-in admin password. TOTP is verified for this change.</p>
<form method="post" action="/admin/security">
<input type="hidden" name="csrf" value="${escapeHtml(context.csrfToken)}">
<label>Current password <input name="current_password" type="password" autocomplete="current-password" required></label>
<label>Current TOTP code <input name="totp" type="text" inputmode="numeric" autocomplete="one-time-code" required></label>
<label>New password <input name="new_password" type="password" autocomplete="new-password" minlength="12" required></label>
<button type="submit">Change password</button>
</form>`,
        context,
      ),
    );
  });

  app.post('/admin/security', async (request, reply) => {
    const context = await requireSession(request, reply);
    if (context === undefined) return;
    const form = formBody(request);
    if (form.get('csrf') !== context.csrfToken) {
      return html(reply, 400, page('Bad request', '<p>Invalid CSRF token.</p>', context));
    }
    try {
      await deps.service.changePassword(
        context.adminId,
        form.get('current_password') ?? '',
        (form.get('totp') ?? '').replace(/\s+/gu, ''),
        form.get('new_password') ?? '',
      );
    } catch {
      return html(
        reply,
        400,
        page('Password not changed', '<p>Current credentials were invalid or the new password is too short.</p>', context),
      );
    }
    return html(
      reply,
      200,
      page('Password changed', '<p>The admin password was changed; other sessions are unaffected.</p>', context),
    );
  });

  app.get('/admin/system', async (request, reply) => {
    const context = await requireSession(request, reply);
    if (context === undefined) return;
    return html(
      reply,
      200,
      page('System', systemPage(await deps.service.systemInfo(), context), context),
    );
  });

  app.get('/admin/backup', async (request, reply) => {
    const context = await requireSession(request, reply);
    if (context === undefined) return;
    return html(reply, 200, page('Backup', backupPage(context), context));
  });

  app.get('/admin/backup/download', async (request, reply) => {
    const context = await requireSession(request, reply);
    if (context === undefined) return;
    if (deps.backup === undefined) {
      return html(reply, 503, page('Backup unavailable', '<p>The backup service is not configured on this server.</p>', context));
    }
    try {
      const dump = await deps.backup.dump();
      await deps.service.recordOperation('admin.backup.downloaded', {
        bytes: dump.length,
      });
      const stamp = new Date().toISOString().replace(/[:.]/gu, '-');
      return reply
        .header('content-type', 'application/octet-stream')
        .header(
          'content-disposition',
          `attachment; filename="tessera-accounts-${stamp}.dump"`,
        )
        .header('cache-control', 'no-store')
        .code(200)
        .send(dump);
    } catch {
      return html(reply, 500, page('Backup failed', '<p>The accounts backup could not be generated.</p>', context));
    }
  });

  app.post('/admin/backup/restore', async (request, reply) => {
    const context = await requireSession(request, reply);
    if (context === undefined) return;
    if (deps.backup === undefined) {
      return html(reply, 503, page('Restore unavailable', '<p>The backup service is not configured on this server.</p>', context));
    }
    const fields = new Map<string, string>();
    let dump: Buffer | undefined;
    try {
      for await (const part of request.parts()) {
        if (part.type === 'file') {
          if (part.fieldname === 'dump') {
            dump = await part.toBuffer();
          } else {
            part.file.resume();
          }
        } else {
          fields.set(part.fieldname, String(part.value));
        }
      }
    } catch {
      return html(reply, 400, page('Restore failed', '<p>The uploaded backup could not be read (limit 100 MiB).</p>', context));
    }
    if (
      fields.get('csrf') !== context.csrfToken ||
      fields.get('confirm') !== 'RESTORE_ACCOUNTS' ||
      dump === undefined
    ) {
      return html(reply, 400, page('Restore failed', '<p>Invalid CSRF/confirmation or missing backup file.</p>', context));
    }
    try {
      await deps.backup.restore(dump);
      await deps.service.recordOperation('admin.backup.restored', {
        bytes: dump.length,
      });
      return html(
        reply,
        200,
        page(
          'Accounts restored',
          '<p>The accounts database backup was restored. Existing admin sessions may need to sign in again.</p>',
          context,
        ),
      );
    } catch {
      return html(
        reply,
        400,
        page(
          'Restore failed',
          '<p>The backup was rejected or the restore transaction failed. The database was not partially restored (single-transaction restore).</p>',
          context,
        ),
      );
    }
  });
}

function systemPage(
  info: {
    version: string;
    nodeVersion: string;
    uptimeSeconds: number;
    databaseVersion: string;
    migrationCount: number;
    federationPeers: number;
    signingKeyId: string;
    federationSigningKeyId: string;
    backupAvailable: boolean;
    updateMode: string;
  },
  context: AdminSessionContext,
): string {
  return `<table><tbody>
<tr><th>Application version</th><td><code>${escapeHtml(info.version)}</code></td></tr>
<tr><th>Node.js</th><td><code>${escapeHtml(info.nodeVersion)}</code></td></tr>
<tr><th>Uptime</th><td>${info.uptimeSeconds}s</td></tr>
<tr><th>PostgreSQL</th><td><code>${escapeHtml(info.databaseVersion)}</code></td></tr>
<tr><th>Applied account migrations</th><td>${info.migrationCount}</td></tr>
<tr><th>Federation peers</th><td>${info.federationPeers}</td></tr>
<tr><th>JWT signing key ID</th><td><code>${escapeHtml(info.signingKeyId)}</code></td></tr>
<tr><th>Federation signing key ID</th><td><code>${escapeHtml(info.federationSigningKeyId)}</code></td></tr>
<tr><th>Accounts backup</th><td>${info.backupAvailable ? 'available' : 'unavailable'}</td></tr>
<tr><th>Update mode</th><td><code>${escapeHtml(info.updateMode)}</code> — updates are applied by the host operator; there is no self-update endpoint.</td></tr>
</tbody></table>
<p>Health: the process is serving this page, auth/relay Docker healthchecks cover their probes, and the database query above succeeded.</p>`;
}

function backupPage(context: AdminSessionContext): string {
  return `<p><strong>Accounts database only.</strong> The relay database is intentionally not backed up: its envelopes are disposable and must not be restored.</p>
<p>Download the accounts dump and store it offline with the local KMS files. A backup without the matching KMS files cannot decrypt account fields.</p>
<p><a href="/admin/backup/download">Download accounts backup</a></p>
<h2>Restore</h2>
<p>Restoring replaces the accounts database inside a single transaction. Download a fresh backup first. This action is destructive and is recorded in the audit log.</p>
<form method="post" action="/admin/backup/restore" enctype="multipart/form-data">
<input type="hidden" name="csrf" value="${escapeHtml(context.csrfToken)}">
<label>Confirmation phrase <input type="text" name="confirm" required placeholder="RESTORE_ACCOUNTS"></label>
<label>Backup file <input type="file" name="dump" accept=".dump,application/octet-stream" required></label>
<button type="submit">Restore accounts</button>
</form>`;
}

function formBody(request: FastifyRequest): URLSearchParams {
  return request.body instanceof URLSearchParams ? request.body : new URLSearchParams();
}

function readCookie(header: string | undefined, name: string): string | undefined {
  if (header === undefined) return undefined;
  for (const part of header.split(';')) {
    const [key, ...rest] = part.trim().split('=');
    if (key === name) return rest.join('=');
  }
  return undefined;
}

function html(reply: FastifyReply, status: number, body: string): FastifyReply {
  reply.header('content-type', 'text/html; charset=utf-8');
  reply.header(
    'content-security-policy',
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  );
  reply.header('cache-control', 'no-store');
  reply.header('x-content-type-options', 'nosniff');
  return reply.code(status).send(body);
}

function page(title: string, body: string, context?: AdminSessionContext): string {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} — Tessera admin</title>
<style>
body{font-family:system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem;line-height:1.4}
nav a{margin-right:1rem}
table{border-collapse:collapse;width:100%;margin:1rem 0}
th,td{border:1px solid #ccc;padding:.35rem .5rem;text-align:left;vertical-align:top}
code{background:#f3f3f3;padding:.15rem .3rem}
label{display:block;margin:.6rem 0}
input[type=text],input[type=password]{width:22rem;max-width:100%}
button{margin-top:.5rem}
</style></head><body>
<h1>${escapeHtml(title)}</h1>
${context === undefined ? '' : nav(context)}
${body}
</body></html>`;
}

function nav(context: AdminSessionContext): string {
  return `<nav>
<a href="/admin">Dashboard</a>
<a href="/admin/invites">Invitations</a>
<a href="/admin/users">Users</a>
<a href="/admin/federation">Federation</a>
<a href="/admin/system">System</a>
<a href="/admin/backup">Backup</a>
<a href="/admin/security">Security</a>
<a href="/admin/audit">Audit</a>
<form method="post" action="/admin/logout" style="display:inline">
<input type="hidden" name="csrf" value="${escapeHtml(context.csrfToken)}">
<button type="submit">Sign out</button>
</form>
</nav>`;
}

function loginForm(error?: string): string {
  return `${error === undefined ? '' : `<p>${escapeHtml(error)}</p>`}
<form method="post" action="/admin/login">
<label>Username <input name="username" type="text" autocomplete="username" required></label>
<label>Password <input name="password" type="password" autocomplete="current-password" required></label>
<label>TOTP code <input name="totp" type="text" inputmode="numeric" autocomplete="one-time-code" required></label>
<button type="submit">Sign in</button>
</form>`;
}

function invitesPage(
  invites: Array<{
    id: string;
    localpart: string | null;
    expires_at: Date | string;
    consumed_at: Date | string | null;
    created_at: Date | string;
  }>,
  context: AdminSessionContext,
): string {
  const rows = invites
    .map(
      (invite) => `<tr><td>${escapeHtml(invite.id)}</td><td>${escapeHtml(
        invite.localpart ?? '—',
      )}</td><td>${escapeHtml(
        formatDate(invite.created_at),
      )}</td><td>${escapeHtml(formatDate(invite.expires_at))}</td><td>${
        invite.consumed_at === null ? 'unused' : `used ${escapeHtml(formatDate(invite.consumed_at))}`
      }</td></tr>`,
    )
    .join('');
  return `<form method="post" action="/admin/invites">
<input type="hidden" name="csrf" value="${escapeHtml(context.csrfToken)}">
<label>Localpart <input name="localpart" type="text" required
  pattern="[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]"></label>
<button type="submit">Create one-time invite</button>
</form>
<p>Each localpart is unique in this organization; the address is localpart@this-server-domain.</p>
<table><thead><tr><th>ID</th><th>Localpart</th><th>Created</th><th>Expires</th><th>Status</th></tr></thead>
<tbody>${rows || '<tr><td colspan="5">No invites yet.</td></tr>'}</tbody></table>`;
}

function federationPage(
  peers: FederationPeer[],
  context: AdminSessionContext,
): string {
  const rows = peers
    .map((peer) => {
      const fingerprints = federationKeyFingerprints(peer.server_keys).join('; ');
      const lastSeen =
        peer.last_seen_at === null || peer.last_seen_at === undefined
          ? 'never'
          : formatDate(peer.last_seen_at);
      const status = peer.allowed ? 'allowed' : 'blocked';
      const statusAction = peer.allowed ? 'block' : 'allow';
      return `<tr><td>${escapeHtml(peer.domain)}</td><td>${escapeHtml(peer.endpoint)}</td><td><code>${escapeHtml(
        fingerprints,
      )}</code></td><td>${status}</td><td>${escapeHtml(lastSeen)}</td><td>${escapeHtml(
        peer.last_error ?? '—',
      )}</td><td>${escapeHtml(formatDate(peer.discovered_at))}</td><td>
<form method="post" action="/admin/federation/rediscover" style="margin:0">
<input type="hidden" name="csrf" value="${escapeHtml(context.csrfToken)}">
<input type="hidden" name="domain" value="${escapeHtml(peer.domain)}">
<button type="submit">Re-discover keys</button></form>
<form method="post" action="/admin/federation/status" style="margin:0">
<input type="hidden" name="csrf" value="${escapeHtml(context.csrfToken)}">
<input type="hidden" name="domain" value="${escapeHtml(peer.domain)}">
<input type="hidden" name="action" value="${statusAction}">
<button type="submit">${peer.allowed ? 'Block' : 'Allow'}</button></form>
<form method="post" action="/admin/federation/remove" style="margin:0">
<input type="hidden" name="csrf" value="${escapeHtml(context.csrfToken)}">
<input type="hidden" name="domain" value="${escapeHtml(peer.domain)}">
<button type="submit">Remove</button></form></td></tr>`;
    })
    .join('');
  return `<form method="post" action="/admin/federation">
<input type="hidden" name="csrf" value="${escapeHtml(context.csrfToken)}">
<label>Peer domain <input name="domain" type="text" placeholder="partner.example.org" required></label>
<button type="submit">Discover and allow</button>
</form>
<p>The server fetches <code>https://&lt;domain&gt;/.well-known/tessera-federation.json</code> over HTTPS and allows only validated peers. Signed address resolution, remote prekey lookup, device-facing remote send and server-to-server envelope delivery are available. Android remote contacts, attachments, receipts and safety-number verification are implemented and covered by the two-transport core test. Key IDs are shown as kids with a SHA-256 fingerprint over the public EC key material; compare fingerprints out of band before allowing a peer.</p>
<table><thead><tr><th>Domain</th><th>Endpoint</th><th>Server keys (kid: fingerprint)</th><th>Status</th><th>Last seen</th><th>Last error</th><th>Discovered</th><th>Actions</th></tr></thead>
<tbody>${rows || '<tr><td colspan="8">No federation peers yet.</td></tr>'}</tbody></table>`;
}

function usersPage(
  users: Array<{ id: string; status: string; created_at: Date | string; device_count: string | number }>,
  devices: Array<{ id: string; account_id: string; platform: string; status: string; created_at: Date | string }>,
): string {
  const userRows = users
    .map(
      (user) => `<tr><td>${escapeHtml(user.id)}</td><td>${escapeHtml(user.status)}</td><td>${escapeHtml(
        formatDate(user.created_at),
      )}</td><td>${escapeHtml(String(user.device_count))}</td></tr>`,
    )
    .join('');
  const deviceRows = devices
    .map(
      (device) => `<tr><td>${escapeHtml(device.id)}</td><td>${escapeHtml(device.account_id)}</td><td>${escapeHtml(
        device.platform,
      )}</td><td>${escapeHtml(device.status)}</td><td>${escapeHtml(formatDate(device.created_at))}</td></tr>`,
    )
    .join('');
  return `<h2>Users</h2>
<table><thead><tr><th>Account</th><th>Status</th><th>Created</th><th>Devices</th></tr></thead>
<tbody>${userRows || '<tr><td colspan="4">No accounts yet.</td></tr>'}</tbody></table>
<h2>Devices</h2>
<table><thead><tr><th>Device</th><th>Account</th><th>Platform</th><th>Status</th><th>Created</th></tr></thead>
<tbody>${deviceRows || '<tr><td colspan="5">No devices yet.</td></tr>'}</tbody></table>`;
}

function auditPage(
  events: Array<{ occurred_at: Date | string; event_type: string; outcome: string }>,
): string {
  const rows = events
    .map(
      (event) => `<tr><td>${escapeHtml(formatDate(event.occurred_at))}</td><td>${escapeHtml(
        event.event_type,
      )}</td><td>${escapeHtml(event.outcome)}</td></tr>`,
    )
    .join('');
  return `<table><thead><tr><th>Time</th><th>Event</th><th>Outcome</th></tr></thead>
<tbody>${rows || '<tr><td colspan="3">No audit events.</td></tr>'}</tbody></table>`;
}

function formatDate(value: Date | string): string {
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toISOString();
}

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}
