import { Hono } from 'hono';
import { getCookie, setCookie, deleteCookie } from 'hono/cookie';

type Bindings = { DB: D1Database };
type Variables = { user: { id: string; username: string } | null };

const app = new Hono<{ Bindings: Bindings; Variables: Variables }>();

async function hashText(text: string, salt = '') {
  const data = new TextEncoder().encode(salt + text);
  const hash = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hash)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

// Check auto-login cookie on every API call
app.use('/api/*', async (c, next) => {
  const token = getCookie(c, 'auth_token');
  c.set('user', null);
  if (token) {
    const session = await c.env.DB.prepare(
      `SELECT users.id, users.username FROM sessions
       JOIN users ON sessions.user_id = users.id
       WHERE sessions.token_hash = ? AND sessions.expires_at > ?`
    ).bind(await hashText(token), Date.now()).first<{ id: string; username: string }>();
    if (session) c.set('user', session);
  }
  await next();
});

// Check who is currently logged in
app.get('/api/me', (c) => c.json({ user: c.get('user') }));

// Sign In or Create Account
app.post('/api/login', async (c) => {
  const form = await c.req.parseBody();
  const username = String(form.username || '').trim();
  const password = String(form.password || '');
  const mode = String(form.mode);
  let userId = '';

  if (mode === 'signup') {
    const taken = await c.env.DB.prepare('SELECT id FROM users WHERE username = ?').bind(username).first();
    if (taken) return c.redirect('/?error=Username+taken');
    userId = crypto.randomUUID();
    const salt = crypto.randomUUID();
    await c.env.DB.prepare('INSERT INTO users (id, username, password_hash, salt) VALUES (?, ?, ?, ?)')
      .bind(userId, username, await hashText(password, salt), salt).run();
  } else {
    const user = await c.env.DB.prepare('SELECT * FROM users WHERE username = ?')
      .bind(username).first<{ id: string; password_hash: string; salt: string }>();
    if (!user || (await hashText(password, user.salt)) !== user.password_hash) {
      return c.redirect('/?error=Wrong+username+or+password');
    }
    userId = user.id;
  }

  const rawToken = crypto.randomUUID() + crypto.randomUUID();
  await c.env.DB.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
    .bind(await hashText(rawToken), userId, Date.now() + 30 * 24 * 60 * 60 * 1000).run();

  setCookie(c, 'auth_token', rawToken, { httpOnly: true, secure: true, sameSite: 'Lax', path: '/', maxAge: 2592000 });
  return c.redirect('/chat.html');
});

// Log Out
app.post('/api/logout', async (c) => {
  const token = getCookie(c, 'auth_token');
  if (token) await c.env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await hashText(token)).run();
  deleteCookie(c, 'auth_token', { path: '/' });
  return c.redirect('/');
});

// Get latest 30 messages
app.get('/api/messages', async (c) => {
  if (!c.get('user')) return c.json({ error: 'Unauthorized' }, 401);
  const { results } = await c.env.DB.prepare(
    'SELECT id, username, body, created_at FROM messages ORDER BY created_at DESC LIMIT 30'
  ).all();
  return c.json((results || []).reverse());
});

// Send a message
app.post('/api/send', async (c) => {
  const user = c.get('user');
  if (!user) return c.redirect('/');
  const form = await c.req.parseBody();
  const body = String(form.body || '').trim();
  if (body) {
    await c.env.DB.prepare('INSERT INTO messages (id, username, body, created_at) VALUES (?, ?, ?, ?)')
      .bind(crypto.randomUUID(), user.username, body.slice(0, 500), Date.now()).run();
  }
  return c.redirect('/chat.html');
});

export default app;
