// A single sign-on server for development and testing only: the OAuth 2 authorization-code flow
// of the internal SSO (authorize, token, user info, token info, logout), with a real sign-in form
// and an SSO session. No dependencies, no internet. Never expose it outside the machine.
import {
  createSign,
  generateKeyPairSync,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 4800);
const HOST = process.env.HOST || '127.0.0.1';
const TOKEN_SECONDS = Number(process.env.TOKEN_SECONDS || 3600);
const CODE_SECONDS = 60;
const SESSION_COOKIE = 'sso_dev_session';
const SESSION_SECONDS = 8 * 60 * 60;

/** Users and clients are read again on every use: edit the files, no restart needed. */
export function readJson(name) {
  return JSON.parse(readFileSync(path.join(here, name), 'utf8'));
}
const users = () => readJson('users.json').users;
const clients = () => readJson('clients.json').clients;

const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
const codes = new Map(); // code -> { user, clientId, redirectUri, scope, expires }
const tokens = new Map(); // access token -> { user, clientId, scope, expires }
const refreshTokens = new Map(); // refresh token -> { user, clientId, scope }
const sessions = new Map(); // SSO session id -> { user, expires }

const random = () => randomBytes(24).toString('base64url');
const now = () => Math.floor(Date.now() / 1000);
const encode = (value) =>
  Buffer.from(JSON.stringify(value)).toString('base64url');

/** The user as the SSO gives it: no password. */
function publicUser(user) {
  return {
    loginName: user.loginName,
    name: user.name,
    department: user.department ?? null,
    email: user.email ?? null,
  };
}

function findUser(loginName) {
  const key = String(loginName ?? '')
    .trim()
    .toLowerCase();
  return users().find((u) => u.loginName.toLowerCase() === key) ?? null;
}

function sameText(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
}

function findClient(clientId) {
  return clients().find((c) => c.clientId === clientId) ?? null;
}

function signedJwt(user, clientId, scope, expires) {
  const body = `${encode({ alg: 'RS256', typ: 'JWT', kid: 'sso-dev' })}.${encode(
    {
      iss: `http://${HOST}:${PORT}`,
      user_name: user.loginName,
      client_id: clientId,
      scope: scope ? scope.split(' ') : [],
      exp: expires,
      jti: random(),
    },
  )}`;
  const signature = createSign('RSA-SHA256').update(body).sign(pair.privateKey);
  return `${body}.${signature.toString('base64url')}`;
}

function issueTokens(user, clientId, scope) {
  const expires = now() + TOKEN_SECONDS;
  const accessToken = signedJwt(user, clientId, scope, expires);
  const refreshToken = random();
  tokens.set(accessToken, { user, clientId, scope, expires });
  refreshTokens.set(refreshToken, { user, clientId, scope });
  return {
    access_token: accessToken,
    token_type: 'bearer',
    expires_in: TOKEN_SECONDS,
    refresh_token: refreshToken,
    scope: scope ?? '',
  };
}

function liveToken(header) {
  const token = String(header ?? '').replace(/^Bearer\s+/i, '');
  const entry = tokens.get(token);
  if (!entry) return null;
  if (entry.expires < now()) {
    tokens.delete(token);
    return null;
  }
  return entry;
}

function cookies(request) {
  return Object.fromEntries(
    String(request.headers.cookie ?? '')
      .split(';')
      .map((part) => part.trim().split('='))
      .filter(([name]) => name)
      .map(([name, ...rest]) => [name, decodeURIComponent(rest.join('='))]),
  );
}

function liveSession(request) {
  const id = cookies(request)[SESSION_COOKIE];
  const session = id ? sessions.get(id) : null;
  if (!session || session.expires < now()) return null;
  // The user may have been removed or locked since.
  const user = findUser(session.user.loginName);
  return user && !user.locked ? { id, user } : null;
}

/** Client credentials from Basic auth or from the form. */
function clientOf(request, form) {
  const basic = String(request.headers.authorization ?? '');
  let id = form.get('client_id');
  let secret = form.get('client_secret');
  if (/^Basic\s+/i.test(basic)) {
    const [a, ...b] = Buffer.from(basic.replace(/^Basic\s+/i, ''), 'base64')
      .toString('utf8')
      .split(':');
    id = decodeURIComponent(a);
    secret = decodeURIComponent(b.join(':'));
  }
  const client = findClient(id);
  return client && sameText(client.clientSecret, secret ?? '') ? client : null;
}

function readBody(request) {
  return new Promise((resolve, reject) => {
    let body = '';
    request.on('data', (chunk) => {
      body += chunk;
      if (body.length > 64 * 1024) {
        reject(new Error('body too large'));
        request.destroy();
      }
    });
    request.on('end', () => resolve(body));
    request.on('error', reject);
  });
}

const escapeHtml = (text) =>
  String(text ?? '').replace(
    /[&<>"']/g,
    (c) =>
      ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[
        c
      ],
  );

function page(title, body) {
  return `<!DOCTYPE html>
<html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} - SSO dev</title>
<style>
  body { font-family: system-ui, Segoe UI, sans-serif; background: #0f172a; color: #0f172a; margin: 0;
         min-height: 100vh; display: flex; align-items: center; justify-content: center; }
  main { background: #fff; border-radius: 14px; padding: 28px 32px; width: min(560px, 92vw);
         box-shadow: 0 20px 50px rgba(0,0,0,.35); }
  h1 { font-size: 20px; margin: 0 0 4px; } p.note { color: #64748b; font-size: 13px; margin: 0 0 18px; }
  .badge { display: inline-block; background: #fef3c7; color: #92400e; font-size: 11px; padding: 2px 8px;
           border-radius: 99px; margin-bottom: 10px; }
  label { display: block; font-size: 13px; font-weight: 600; margin: 12px 0 4px; }
  input { width: 100%; box-sizing: border-box; padding: 10px 12px; border: 1px solid #cbd5e1;
          border-radius: 8px; font-size: 14px; }
  button, a.button { margin-top: 18px; width: 100%; padding: 11px; border: 0; border-radius: 8px;
           background: #2563eb; color: #fff; font-size: 14px; font-weight: 600; cursor: pointer;
           display: block; text-align: center; text-decoration: none; }
  .error { background: #fee2e2; color: #991b1b; padding: 8px 12px; border-radius: 8px; font-size: 13px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 8px; }
  td, th { text-align: left; padding: 6px 4px; border-bottom: 1px solid #e2e8f0; }
  .pick { background: none; border: 0; color: #2563eb; cursor: pointer; padding: 0; font: inherit;
          width: auto; margin: 0; }
  code { background: #f1f5f9; padding: 1px 5px; border-radius: 4px; font-size: 12px; }
</style></head><body><main>${body}</main></body></html>`;
}

function loginPage(params, error = '', username = '') {
  const hidden = [
    'client_id',
    'redirect_uri',
    'state',
    'scope',
    'response_type',
  ]
    .map(
      (name) =>
        `<input type="hidden" name="${name}" value="${escapeHtml(params.get(name) ?? '')}">`,
    )
    .join('');
  const rows = users()
    .map(
      (u) =>
        `<tr><td><button type="button" class="pick" data-user="${escapeHtml(u.loginName)}">${escapeHtml(u.loginName)}</button></td>
         <td>${escapeHtml(u.name)}</td><td>${escapeHtml(u.department ?? '')}${u.locked ? ' (bị khóa)' : ''}</td></tr>`,
    )
    .join('');
  const client = findClient(params.get('client_id'));
  return page(
    'Đăng nhập',
    `<span class="badge">Chỉ để phát triển và kiểm thử</span>
     <h1>Đăng nhập SSO</h1>
     <p class="note">Ứng dụng <b>${escapeHtml(client?.name ?? params.get('client_id'))}</b> yêu cầu đăng nhập.</p>
     ${error ? `<p class="error">${escapeHtml(error)}</p>` : ''}
     <form method="post" action="/login">${hidden}
       <label for="username">Tên đăng nhập</label>
       <input id="username" name="username" autocomplete="username" required autofocus value="${escapeHtml(username)}">
       <label for="password">Mật khẩu</label>
       <input id="password" name="password" type="password" autocomplete="current-password" required>
       <button type="submit">Đăng nhập</button>
     </form>
     <details style="margin-top:18px"><summary style="cursor:pointer;font-size:13px">Tài khoản thử (bấm tên để điền)</summary>
       <table><tr><th>Tên đăng nhập</th><th>Họ tên</th><th>Bộ phận</th></tr>${rows}</table>
       <p class="note" style="margin-top:8px">Mật khẩu nằm trong <code>users.json</code>.</p>
     </details>
     <script>
       document.querySelectorAll('.pick').forEach(function (b) {
         b.addEventListener('click', function () {
           document.getElementById('username').value = b.dataset.user;
           document.getElementById('password').focus();
         });
       });
     </script>`,
  );
}

/** Checks the authorize parameters; an error before the redirect URI is trusted is shown, not sent. */
function checkAuthorize(params) {
  const client = findClient(params.get('client_id'));
  if (!client) return { error: 'client_id không đúng.' };
  const redirectUri = params.get('redirect_uri') ?? '';
  if (!client.redirectUris.includes(redirectUri))
    return {
      error: `redirect_uri chưa được khai báo cho client này: ${redirectUri}`,
    };
  if ((params.get('response_type') ?? 'code') !== 'code')
    return { error: 'Chỉ hỗ trợ response_type=code.' };
  return { client, redirectUri };
}

function redirectWithCode(response, user, client, params, extraHeaders = {}) {
  const code = random();
  codes.set(code, {
    user: publicUser(user),
    clientId: client.clientId,
    redirectUri: params.get('redirect_uri'),
    scope: params.get('scope') || '',
    expires: now() + CODE_SECONDS,
  });
  const back = new URL(params.get('redirect_uri'));
  back.searchParams.set('code', code);
  if (params.get('state')) back.searchParams.set('state', params.get('state'));
  response.writeHead(302, { location: back.toString(), ...extraHeaders });
  response.end();
}

function sendJson(response, status, body, headers = {}) {
  response.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...headers,
  });
  response.end(JSON.stringify(body));
}

function sendHtml(response, status, html, headers = {}) {
  response.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    ...headers,
  });
  response.end(html);
}

/** A logout may only send the browser back to an address of a known client. */
function allowedReturn(target) {
  try {
    const url = new URL(target);
    return clients().some((c) =>
      c.redirectUris.some((r) => new URL(r).origin === url.origin),
    );
  } catch {
    return false;
  }
}

async function handle(request, response) {
  const url = new URL(request.url, `http://${HOST}:${PORT}`);
  const route = `${request.method} ${url.pathname}`;

  if (route === 'GET /authorize') {
    const checked = checkAuthorize(url.searchParams);
    if (checked.error)
      return sendHtml(
        response,
        400,
        page('Lỗi', `<h1>Yêu cầu không hợp lệ</h1><p class="error">${escapeHtml(checked.error)}</p>`),
      );
    // An open SSO session signs in at once, as a real SSO does; prompt=login asks again.
    const session = liveSession(request);
    if (session && url.searchParams.get('prompt') !== 'login')
      return redirectWithCode(response, session.user, checked.client, url.searchParams);
    return sendHtml(response, 200, loginPage(url.searchParams));
  }

  if (route === 'POST /login') {
    const form = new URLSearchParams(await readBody(request));
    const checked = checkAuthorize(form);
    if (checked.error)
      return sendHtml(
        response,
        400,
        page('Lỗi', `<h1>Yêu cầu không hợp lệ</h1><p class="error">${escapeHtml(checked.error)}</p>`),
      );
    const username = form.get('username') ?? '';
    const user = findUser(username);
    if (!user || !sameText(user.password, form.get('password') ?? ''))
      return sendHtml(
        response,
        401,
        loginPage(form, 'Sai tên đăng nhập hoặc mật khẩu.', username),
      );
    if (user.locked)
      return sendHtml(
        response,
        403,
        loginPage(form, 'Tài khoản này đang bị khóa trên SSO.', username),
      );
    const id = random();
    sessions.set(id, { user: publicUser(user), expires: now() + SESSION_SECONDS });
    console.log(`signed in: ${user.loginName}`);
    return redirectWithCode(response, user, checked.client, form, {
      'set-cookie': `${SESSION_COOKIE}=${id}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_SECONDS}`,
    });
  }

  if (route === 'POST /token') {
    const form = new URLSearchParams(await readBody(request));
    const client = clientOf(request, form);
    if (!client) return sendJson(response, 401, { error: 'invalid_client' });
    const grant = form.get('grant_type');
    if (grant === 'authorization_code') {
      const entry = codes.get(form.get('code'));
      codes.delete(form.get('code'));
      if (
        !entry ||
        entry.expires < now() ||
        entry.clientId !== client.clientId ||
        entry.redirectUri !== form.get('redirect_uri')
      )
        return sendJson(response, 400, { error: 'invalid_grant' });
      return sendJson(response, 200, issueTokens(entry.user, client.clientId, entry.scope));
    }
    if (grant === 'refresh_token') {
      const entry = refreshTokens.get(form.get('refresh_token'));
      if (!entry || entry.clientId !== client.clientId)
        return sendJson(response, 400, { error: 'invalid_grant' });
      refreshTokens.delete(form.get('refresh_token'));
      const user = findUser(entry.user.loginName);
      if (!user || user.locked)
        return sendJson(response, 400, { error: 'invalid_grant' });
      return sendJson(response, 200, issueTokens(publicUser(user), client.clientId, entry.scope));
    }
    return sendJson(response, 400, { error: 'unsupported_grant_type' });
  }

  if (route === 'GET /user/current') {
    const entry = liveToken(request.headers.authorization);
    return entry
      ? sendJson(response, 200, { result: entry.user })
      : sendJson(response, 401, { error: 'invalid_token' });
  }

  if (route === 'POST /check_token') {
    const form = new URLSearchParams(await readBody(request));
    if (!clientOf(request, form))
      return sendJson(response, 401, { error: 'invalid_client' });
    const entry = liveToken(form.get('token'));
    return entry
      ? sendJson(response, 200, {
          active: true,
          user_name: entry.user.loginName,
          client_id: entry.clientId,
          exp: entry.expires,
          result: entry.user,
        })
      : sendJson(response, 200, { active: false });
  }

  if (route === 'GET /.well-known/jwks.json') {
    const key = pair.publicKey.export({ format: 'jwk' });
    return sendJson(response, 200, {
      keys: [{ ...key, use: 'sig', alg: 'RS256', kid: 'sso-dev' }],
    });
  }

  if (route === 'GET /logout') {
    const session = liveSession(request);
    if (session) sessions.delete(session.id);
    const clear = `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;
    const target = url.searchParams.get('redirectUrl') ?? '';
    if (target && allowedReturn(target)) {
      response.writeHead(302, { location: target, 'set-cookie': clear });
      return response.end();
    }
    return sendHtml(
      response,
      200,
      page('Đã đăng xuất', '<h1>Đã đăng xuất khỏi SSO</h1><p class="note">Bạn có thể đóng trang này.</p>'),
      { 'set-cookie': clear },
    );
  }

  if (route === 'GET /') {
    const session = liveSession(request);
    const base = `http://${HOST}:${PORT}`;
    const list = clients()
      .map((c) => `<tr><td>${escapeHtml(c.name)}</td><td><code>${escapeHtml(c.clientId)}</code></td></tr>`)
      .join('');
    return sendHtml(
      response,
      200,
      page(
        'SSO dev',
        `<span class="badge">Chỉ để phát triển và kiểm thử</span>
         <h1>SSO dev đang chạy</h1>
         <p class="note">${session ? `Đang đăng nhập: <b>${escapeHtml(session.user.loginName)}</b>` : 'Chưa có phiên SSO.'}</p>
         <table>
           <tr><th>Địa chỉ</th><th>Giá trị</th></tr>
           <tr><td>Authorize</td><td><code>${base}/authorize</code></td></tr>
           <tr><td>Token</td><td><code>${base}/token</code></td></tr>
           <tr><td>User info</td><td><code>${base}/user/current</code></td></tr>
           <tr><td>Token info</td><td><code>${base}/check_token</code></td></tr>
           <tr><td>Logout</td><td><code>${base}/logout</code></td></tr>
         </table>
         <table><tr><th>Client</th><th>client_id</th></tr>${list}</table>
         ${session ? '<a class="button" href="/logout">Đăng xuất SSO</a>' : ''}`,
      ),
    );
  }

  sendJson(response, 404, { error: 'not_found' });
}

export function start(port = PORT, host = HOST) {
  const server = createServer((request, response) => {
    handle(request, response).catch((error) => {
      console.error(error);
      if (!response.headersSent) sendJson(response, 500, { error: 'server_error' });
      else response.end();
    });
  });
  return new Promise((resolve) => server.listen(port, host, () => resolve(server)));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await start();
  console.log(`SSO dev: http://${HOST}:${PORT}  (development and testing only)`);
}
