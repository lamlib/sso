// The whole flow against a running server: sign-in form, code, token, user info, refresh, logout.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { readJson, start } from './server.mjs';

const client = readJson('clients.json').clients[0];
const user = readJson('users.json').users.find((u) => !u.locked);
const locked = readJson('users.json').users.find((u) => u.locked);
const redirectUri = client.redirectUris[0];
let server;
let base;

before(async () => {
  server = await start(0, '127.0.0.1');
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

const basic = `Basic ${Buffer.from(`${client.clientId}:${client.clientSecret}`).toString('base64')}`;
const authorize = new URLSearchParams({
  response_type: 'code',
  client_id: client.clientId,
  redirect_uri: redirectUri,
  state: 'tool-manager',
});

async function signIn(username, password) {
  return fetch(`${base}/login`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ ...Object.fromEntries(authorize), username, password }),
  });
}

async function token(body) {
  return fetch(`${base}/token`, {
    method: 'POST',
    headers: { authorization: basic, 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(body),
  });
}

test('the authorize page shows the sign-in form; an unknown redirect is refused', async () => {
  const form = await fetch(`${base}/authorize?${authorize}`);
  assert.equal(form.status, 200);
  assert.match(await form.text(), /name="password"/);
  const bad = new URLSearchParams(authorize);
  bad.set('redirect_uri', 'http://evil.example/cb');
  assert.equal((await fetch(`${base}/authorize?${bad}`)).status, 400);
});

test('a wrong password and a locked account do not sign in', async () => {
  assert.equal((await signIn(user.loginName, 'wrong')).status, 401);
  assert.equal((await signIn(locked.loginName, locked.password)).status, 403);
});

test('a sign-in gives a code that becomes a token, then the user, then a new token', async () => {
  const answer = await signIn(user.loginName.toUpperCase(), user.password);
  assert.equal(answer.status, 302);
  const back = new URL(answer.headers.get('location'));
  assert.equal(`${back.origin}${back.pathname}`, redirectUri);
  assert.equal(back.searchParams.get('state'), 'tool-manager');
  const code = back.searchParams.get('code');

  const issued = await token({ grant_type: 'authorization_code', code, redirect_uri: redirectUri });
  assert.equal(issued.status, 200);
  const tokens = await issued.json();
  assert.ok(tokens.access_token && tokens.refresh_token);
  // A code is used once.
  const again = await token({ grant_type: 'authorization_code', code, redirect_uri: redirectUri });
  assert.equal(again.status, 400);

  const me = await fetch(`${base}/user/current`, {
    headers: { authorization: `Bearer ${tokens.access_token}` },
  });
  assert.deepEqual((await me.json()).result, {
    loginName: user.loginName,
    name: user.name,
    department: user.department,
    email: user.email,
  });

  const info = await fetch(`${base}/check_token`, {
    method: 'POST',
    headers: { authorization: basic, 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ token: tokens.access_token }),
  });
  assert.equal((await info.json()).user_name, user.loginName);

  const renewed = await token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token });
  assert.equal(renewed.status, 200);
});

test('an open SSO session signs in without the form until logout', async () => {
  const answer = await signIn(user.loginName, user.password);
  const cookie = answer.headers.get('set-cookie').split(';')[0];
  const quick = await fetch(`${base}/authorize?${authorize}`, {
    redirect: 'manual',
    headers: { cookie },
  });
  assert.equal(quick.status, 302);
  assert.ok(new URL(quick.headers.get('location')).searchParams.get('code'));

  const back = encodeURIComponent('http://localhost:18279/tool-manager/api/auth/login');
  const out = await fetch(`${base}/logout?redirectUrl=${back}`, {
    redirect: 'manual',
    headers: { cookie },
  });
  assert.equal(out.status, 302);
  const form = await fetch(`${base}/authorize?${authorize}`, { headers: { cookie } });
  assert.equal(form.status, 200);
  // A logout never sends the browser to an unknown site.
  const open = await fetch(`${base}/logout?redirectUrl=${encodeURIComponent('http://evil.example/')}`, {
    redirect: 'manual',
  });
  assert.equal(open.status, 200);
});

test('a wrong client secret gets no token', async () => {
  const answer = await fetch(`${base}/token`, {
    method: 'POST',
    headers: {
      authorization: `Basic ${Buffer.from(`${client.clientId}:nope`).toString('base64')}`,
      'content-type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({ grant_type: 'authorization_code', code: 'x' }),
  });
  assert.equal(answer.status, 401);
});
