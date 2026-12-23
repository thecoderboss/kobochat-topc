import { Hono } from 'hono';
import { getCookie, setCookie, deleteCookie } from 'hono/cookie';

type Bindings = { DB: D1Database };
type Variables = { user: { id: string; username: string } | null };

const app = new Hono<{ Bindings: Bindings; Variables: Variables }>();

// Prevents hackers from putting <script> tags in chat messages
function clean(text: string) {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

// Scrambles passwords and session tokens safely
async function hashText(text: string, salt = '') {
  const data = new TextEncoder().encode(salt + text);
  const hash = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hash)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

// Runs on every page load: checks if user has a valid auto-login cookie
app.use('*', async (c, next) => {
  const token = getCookie(c, 'auth_token');
  c.set('user', null);

  if (token) {
    const tokenHash = await hashText(token);
    const session = await c.env.DB.prepare(
      `SELECT users.id, users.username FROM sessions
       JOIN users ON sessions.user_id = users.id
       WHERE sessions.token_hash = ? AND sessions.expires_at > ?`
    ).bind(tokenHash, Date.now()).first<{ id: string; username: string }>();

    if (session) c.set('user', session);
  }
  await next();
});

// 1. Login / Sign Up Page (or auto-redirect to /chat if already signed in)
app.get('/', (c) => {
  if (c.get('user')) return c.redirect('/chat');

  return c.html(`
    <!DOCTYPE html>
    <html>
    <head><meta name="viewport" content="width=device-width, initial-scale=1"><title>Sign In</title></head>
    <body style="font-family: sans-serif; max-width: 500px; margin: 40px auto; padding: 10px;">
      <h2>Sign In or Create Account</h2>
      <form method="POST" action="/login">
        <p><input name="username" placeholder="Username" required minlength="3" style="width:100%; padding:8px;"></p>
        <p><input type="password" name="password" placeholder="Password" required minlength="6" style="width:100%; padding:8px;"></p>
        <button type="submit" name="mode" value="signin" style="padding:8px 16px;">Sign In</button>
        <button type="submit" name="mode" value="signup" style="padding:8px 16px;">Create Account</button>
      </form>
    </body>
    </html>
  `);
});

// 2. Handles Sign In & Account Creation
app.post('/login', async (c) => {
  const form = await c.req.parseBody();
  const username = String(form.username || '').trim();
  const password = String(form.password || '');
  const mode = String(form.mode);

  let userId = '';

  if (mode === 'signup') {
    const taken = await c.env.DB.prepare('SELECT id FROM users WHERE username = ?').bind(username).first();
    if (taken) return c.text('Username taken! Go back and pick another.');

    userId = crypto.randomUUID();
    const salt = crypto.randomUUID();
    const passwordHash = await hashText(password, salt);

    await c.env.DB.prepare('INSERT INTO users (id, username, password_hash, salt) VALUES (?, ?, ?, ?)')
      .bind(userId, username, passwordHash, salt).run();
  } else {
    const user = await c.env.DB.prepare('SELECT * FROM users WHERE username = ?')
      .bind(username).first<{ id: string; password_hash: string; salt: string }>();

    if (!user || (await hashText(password, user.salt)) !== user.password_hash) {
      return c.text('Wrong username or password! Go back and try again.');
    }
    userId = user.id;
  }

  // Save a 30-day session so they stay logged in automatically
  const rawToken = crypto.randomUUID() + crypto.randomUUID();
  const tokenHash = await hashText(rawToken);
  const thirtyDays = 30 * 24 * 60 * 60 * 1000;

  await c.env.DB.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
    .bind(tokenHash, userId, Date.now() + thirtyDays).run();

  setCookie(c, 'auth_token', rawToken, {
    httpOnly: true,
    secure: true,
    sameSite: 'Lax',
    path: '/',
    maxAge: 30 * 24 * 60 * 60,
  });

  return c.redirect('/chat');
});

// 3. Log Out Button
app.post('/logout', async (c) => {
  const token = getCookie(c, 'auth_token');
  if (token) {
    await c.env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await hashText(token)).run();
  }
  deleteCookie(c, 'auth_token', { path: '/' });
  return c.redirect('/');
});

// 4. Universal Kobo Chat Room (Works on Libra Colour AND older B&W Kobos)
app.get('/chat', async (c) => {
  const user = c.get('user');
  if (!user) return c.redirect('/');

  const { results } = await c.env.DB.prepare(
    'SELECT id, username, body FROM messages ORDER BY created_at DESC LIMIT 30'
  ).all<{ id: string; username: string; body: string }>();

  const messages = (results || []).reverse();
  const latestId = messages.length > 0 ? messages[messages.length - 1].id : 'none';

  const chatHtml = messages.map((m) => {
    const isMe = m.username === user.username;
    const bg = isMe ? '#e3f2fd' : '#f5f5f5'; // Color on Libra Colour, distinct light greys on B&W Kobos
    const border = isMe ? '2px solid #000' : '1px solid #000';
    return `<div style="background:${bg}; border:${border}; padding:10px; margin-bottom:10px;">
              <strong>${clean(m.username)}:</strong> ${clean(m.body)}
            </div>`;
  }).join('');

  return c.html(`
    <!DOCTYPE html>
    <html>
    <head>
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>Kobo Chat</title>
    </head>
    <body style="font-family: Georgia, serif; max-width: 640px; margin: 12px auto; padding: 10px; color: #000; background: #fff;">
      
      <!-- Classic Table Header (Never breaks on older Kobo browsers) -->
      <table style="width:100%; border-bottom:3px solid #000; padding-bottom:8px; margin-bottom:12px;">
        <tr>
          <td style="text-align:left;"><strong style="font-size:18px;">${clean(user.username)}</strong></td>
          <td style="text-align:right;">
            <form method="POST" action="/logout" style="margin:0;">
              <button type="submit" style="padding:8px 14px; font-size:16px; border:2px solid #000; background:#ffebee; font-weight:bold;">Log Out</button>
            </form>
          </td>
        </tr>
      </table>

      <div style="margin-bottom:12px;">
        <a href="/chat"><button type="button" style="padding:10px 16px; font-size:16px; border:2px solid #000; background:#e8f5e9; font-weight:bold;">Refresh Now</button></a>
      </div>

      <div>${chatHtml || '<p>No messages yet!</p>'}</div>

      <form method="POST" action="/send" style="margin-top:14px;">
        <table style="width:100%;">
          <tr>
            <td style="width:75%; padding-right:8px;">
              <input name="body" placeholder="Write a message..." required maxlength="500" style="width:100%; box-sizing:border-box; padding:12px; font-size:18px; border:2px solid #000;">
            </td>
            <td style="width:25%;">
              <button type="submit" style="width:100%; padding:12px 10px; font-size:18px; border:2px solid #000; background:#fff9c4; font-weight:bold;">Send</button>
            </td>
          </tr>
        </table>
      </form>

      <script>
        // Classic XMLHttpRequest works on both brand-new AND 10-year-old Kobo browsers
        setInterval(function() {
          var xhr = new XMLHttpRequest();
          xhr.open('GET', '/latest', true);
          xhr.onreadystatechange = function() {
            if (xhr.readyState === 4 && xhr.status === 200) {
              if (xhr.responseText !== '${latestId}') {
                window.location.reload();
              }
            }
          };
          xhr.send();
        }, 8000);
      </script>
    </body>
    </html>
  `);
});

app.get('/latest', async (c) => {
  const row = await c.env.DB.prepare('SELECT id FROM messages ORDER BY created_at DESC LIMIT 1').first<{ id: string }>();
  return c.text(row ? row.id : 'none');
});

// 5. Save a New Message
app.post('/send', async (c) => {
  const user = c.get('user');
  if (!user) return c.redirect('/');

  const form = await c.req.parseBody();
  const body = String(form.body || '').trim();

  if (body) {
    await c.env.DB.prepare('INSERT INTO messages (id, username, body, created_at) VALUES (?, ?, ?, ?)')
      .bind(crypto.randomUUID(), user.username, body, Date.now()).run();
  }
  return c.redirect('/chat');
});

export default app;
