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

type Variables = { user: { id: string; username: string; is_admin: number } | null };

// Replace your app.use('/api/*', ...) block with this:
app.use('/api/*', async (c, next) => {
  const token = getCookie(c, 'auth_token');
  c.set('user', null);
  if (token) {
    const session = await c.env.DB.prepare(
      `SELECT users.id, users.username, users.is_admin, users.is_banned FROM sessions
       JOIN users ON sessions.user_id = users.id
       WHERE sessions.token_hash = ? AND sessions.expires_at > ?`
    ).bind(await hashText(token), Date.now()).first<{ id: string; username: string; is_admin: number; is_banned: number }>();

    if (session && !session.is_banned) {
      c.set('user', { id: session.id, username: session.username, is_admin: session.is_admin });
    }
  }
  await next();
});

app.get('/api/me', (c) => {
  c.header('Cache-Control', 'no-store');
  return c.json({ user: c.get('user') });
});

// Kobo-Proof Sign In / Sign Up
app.post('/api/login', async (c) => {
  let username = '';
  let password = '';
  let mode = 'signin';

  try {
    const form = await c.req.parseBody();
    username = String(form.username || '').trim();
    password = String(form.password || '');
    mode = String(form.mode || 'signin');
  } catch (e) {
    // Fallback if Kobo sends raw URL-encoded text without standard headers
    const raw = await c.req.text();
    const params = new URLSearchParams(raw);
    username = String(params.get('username') || '').trim();
    password = String(params.get('password') || '');
    mode = String(params.get('mode') || 'signin');
  }

  if (!username || !password) {
    return c.redirect('/?error=Please+enter+username+and+password');
  }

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
      .bind(username).first<{ id: string; password_hash: string; salt: string; is_banned?: number }>();

    if (!user || (await hashText(password, user.salt)) !== user.password_hash) {
      return c.redirect('/?error=Wrong+username+or+password');
    }
    if (user.is_banned) {
      return c.redirect('/?error=This+account+has+been+banned');
    }
    userId = user.id;
  }

  const rawToken = crypto.randomUUID() + crypto.randomUUID();
  const tenYearsMs = 10 * 365 * 24 * 60 * 60 * 1000;

  await c.env.DB.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
    .bind(await hashText(rawToken), userId, Date.now() + tenYearsMs).run();

  // Safe 1-year cookie Max-Age for 32-bit Kobo browsers (localStorage handles the rest!)
  setCookie(c, 'auth_token', rawToken, {
    httpOnly: true,
    sameSite: 'Lax',
    path: '/',
    maxAge: 31536000,
  });

  // NOTE TO SELF: Change '/chat.html' to '/feed.html' on E-Inkstagram!
  return c.redirect('/chat.html?save_token=' + rawToken);
});

// Log Out
app.post('/api/logout', async (c) => {
  const token = getCookie(c, 'auth_token');
  if (token) await c.env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await hashText(token)).run();
  deleteCookie(c, 'auth_token', { path: '/' });
  return c.redirect('/');
});

// Get all rooms (General + user's DMs & Groups) & Friends list
app.get('/api/sidebar', async (c) => {
  const user = c.get('user');
  if (!user) return c.json({ error: 'Unauthorized' }, 401);

  const { results: privateRooms } = await c.env.DB.prepare(
    `SELECT rooms.id, rooms.name FROM rooms
     JOIN room_members ON rooms.id = room_members.room_id
     WHERE room_members.user_id = ? AND rooms.is_private = 1`
  ).bind(user.id).all();

  const { results: friends } = await c.env.DB.prepare(
    `SELECT users.id, users.username, friends.status,
            CASE WHEN friends.user_id = ? THEN 'outgoing' ELSE 'incoming' END as direction
     FROM friends
     JOIN users ON (users.id = CASE WHEN friends.user_id = ? THEN friends.friend_id ELSE friends.user_id END)
     WHERE friends.user_id = ? OR friends.friend_id = ?`
  ).bind(user.id, user.id, user.id, user.id).all();

  return c.json({
    rooms: [{ id: 'general', name: 'General', is_private: 0 }, ...(privateRooms || [])],
    friends: friends || [],
  });
});
// Create a 1-on-1 DM OR Multi-Friend Group Chat
app.post('/api/rooms/create', async (c) => {
  const user = c.get('user');
  if (!user) return c.redirect('/');

  const form = await c.req.parseBody();
  const rawNames = String(form.usernames || '').split(',').map((s) => s.trim()).filter(Boolean);
  const customGroupName = String(form.group_name || '').trim();

  const validUsers: { id: string; username: string }[] = [];
  for (const name of rawNames) {
    if (name.toLowerCase() === user.username.toLowerCase()) continue;
    const found = await c.env.DB.prepare('SELECT id, username FROM users WHERE username = ?')
      .bind(name).first<{ id: string; username: string }>();
    if (found && !validUsers.some((u) => u.id === found.id)) validUsers.push(found);
  }

  if (validUsers.length === 0) return c.redirect('/chat.html?error=No+valid+users+found');

  // Reuse existing 1-on-1 DM if no custom group name was given
  if (validUsers.length === 1 && !customGroupName) {
    const target = validUsers[0];
    const existing = await c.env.DB.prepare(
      `SELECT r.id FROM rooms r
       JOIN room_members m1 ON r.id = m1.room_id AND m1.user_id = ?
       JOIN room_members m2 ON r.id = m2.room_id AND m2.user_id = ?
       WHERE r.is_private = 1 AND (SELECT COUNT(*) FROM room_members WHERE room_id = r.id) = 2`
    ).bind(user.id, target.id).first<{ id: string }>();
    if (existing) return c.redirect('/chat.html?room=' + existing.id);
  }

  const roomId = crypto.randomUUID();
  const roomName = customGroupName
    ? customGroupName.slice(0, 30)
    : [user.username, ...validUsers.map((u) => u.username)].join(', ').slice(0, 40);

  await c.env.DB.prepare('INSERT INTO rooms (id, name, is_private) VALUES (?, ?, 1)').bind(roomId, roomName).run();
  await c.env.DB.prepare('INSERT INTO room_members (room_id, user_id) VALUES (?, ?)').bind(roomId, user.id).run();
  for (const member of validUsers) {
    await c.env.DB.prepare('INSERT INTO room_members (room_id, user_id) VALUES (?, ?)').bind(roomId, member.id).run();
  }

  return c.redirect('/chat.html?room=' + roomId);
});

// View Members in Current Private Chat
app.get('/api/rooms/members', async (c) => {
  const user = c.get('user');
  if (!user) return c.json({ error: 'Unauthorized' }, 401);
  const roomId = c.req.query('room') || '';
  const isMember = await c.env.DB.prepare('SELECT 1 FROM room_members WHERE room_id = ? AND user_id = ?')
    .bind(roomId, user.id).first();
  if (!isMember) return c.json({ error: 'Forbidden' }, 403);

  const { results } = await c.env.DB.prepare(
    `SELECT users.id, users.username FROM users
     JOIN room_members ON users.id = room_members.user_id
     WHERE room_members.room_id = ?`
  ).bind(roomId).all();
  return c.json(results || []);
});

// Invite Someone to an Existing Private Chat
app.post('/api/rooms/add-member', async (c) => {
  const user = c.get('user');
  if (!user) return c.redirect('/');
  const form = await c.req.parseBody();
  const roomId = String(form.room_id || '');
  const username = String(form.username || '').trim();

  const isMember = await c.env.DB.prepare('SELECT 1 FROM room_members WHERE room_id = ? AND user_id = ?')
    .bind(roomId, user.id).first();
  if (!isMember) return c.text('Access denied', 403);

  const target = await c.env.DB.prepare('SELECT id FROM users WHERE username = ?')
    .bind(username).first<{ id: string }>();
  if (target) {
    await c.env.DB.prepare('INSERT OR IGNORE INTO room_members (room_id, user_id) VALUES (?, ?)')
      .bind(roomId, target.id).run();
  }
  return c.redirect('/chat.html?room=' + encodeURIComponent(roomId));
});

// Leave a Private Chat
app.post('/api/rooms/leave', async (c) => {
  const user = c.get('user');
  if (!user) return c.redirect('/');
  const form = await c.req.parseBody();
  const roomId = String(form.room_id || '');
  await c.env.DB.prepare('DELETE FROM room_members WHERE room_id = ? AND user_id = ?')
    .bind(roomId, user.id).run();
  return c.redirect('/chat.html');
});

// Friends: Add & Accept
app.post('/api/friends/add', async (c) => {
  const user = c.get('user');
  if (!user) return c.redirect('/');
  const form = await c.req.parseBody();
  const target = await c.env.DB.prepare('SELECT id FROM users WHERE username = ?')
    .bind(String(form.username || '').trim()).first<{ id: string }>();

  if (!target || target.id === user.id) return c.redirect('/chat.html?error=User+not+found');

  const incoming = await c.env.DB.prepare('SELECT * FROM friends WHERE user_id = ? AND friend_id = ?')
    .bind(target.id, user.id).first();
  if (incoming) {
    await c.env.DB.prepare("UPDATE friends SET status = 'accepted' WHERE user_id = ? AND friend_id = ?")
      .bind(target.id, user.id).run();
  } else {
    await c.env.DB.prepare("INSERT OR IGNORE INTO friends (user_id, friend_id, status) VALUES (?, ?, 'pending')")
      .bind(user.id, target.id).run();
  }
  return c.redirect('/chat.html');
});

app.post('/api/friends/accept', async (c) => {
  const user = c.get('user');
  if (!user) return c.redirect('/');
  const form = await c.req.parseBody();
  await c.env.DB.prepare("UPDATE friends SET status = 'accepted' WHERE user_id = ? AND friend_id = ?")
    .bind(String(form.friend_id || ''), user.id).run();
  return c.redirect('/chat.html');
});

// Messages: Load (including reply quotes)
app.get('/api/messages', async (c) => {
  const user = c.get('user');
  if (!user) return c.json({ error: 'Unauthorized' }, 401);
  const roomId = c.req.query('room') || 'general';
  if (roomId !== 'general') {
    const member = await c.env.DB.prepare('SELECT 1 FROM room_members WHERE room_id = ? AND user_id = ?')
      .bind(roomId, user.id).first();
    if (!member) return c.json({ error: 'Forbidden' }, 403);
  }
  const { results } = await c.env.DB.prepare(
    `SELECT id, username, body, created_at, reply_to_user, reply_to_body
     FROM messages WHERE room_id = ? ORDER BY created_at DESC LIMIT 35`
  ).bind(roomId).all();
  return c.json((results || []).reverse());
});

// Messages: Send (with optional reply quote)
app.post('/api/send', async (c) => {
  const user = c.get('user');
  if (!user) return c.redirect('/');
  const form = await c.req.parseBody();
  const roomId = String(form.room_id || 'general');
  const body = String(form.body || '').trim();
  const replyUser = String(form.reply_to_user || '').trim() || null;
  const replyBody = String(form.reply_to_body || '').trim().slice(0, 120) || null;

  if (roomId !== 'general') {
    const member = await c.env.DB.prepare('SELECT 1 FROM room_members WHERE room_id = ? AND user_id = ?')
      .bind(roomId, user.id).first();
    if (!member) return c.text('Access denied', 403);
  }
  if (body) {
    await c.env.DB.prepare(
      `INSERT INTO messages (id, room_id, username, body, created_at, reply_to_user, reply_to_body)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).bind(crypto.randomUUID(), roomId, user.username, body.slice(0, 500), Date.now(), replyUser, replyBody).run();
  }
  return c.redirect('/chat.html?room=' + encodeURIComponent(roomId));
});

// Admin: Delete any message
app.post('/api/admin/delete-msg', async (c) => {
  const user = c.get('user');
  if (!user || !user.is_admin) return c.text('Forbidden', 403);
  const form = await c.req.parseBody();
  await c.env.DB.prepare('DELETE FROM messages WHERE id = ?').bind(String(form.msg_id || '')).run();
  return c.redirect('/chat.html?room=' + encodeURIComponent(String(form.room_id || 'general')));
});

// Admin: Get list of all users
app.get('/api/admin/users', async (c) => {
  const user = c.get('user');
  if (!user || !user.is_admin) return c.json({ error: 'Forbidden' }, 403);
  const { results } = await c.env.DB.prepare('SELECT id, username, is_admin, is_banned FROM users ORDER BY username ASC').all();
  return c.json(results || []);
});

// Admin: Ban/Unban or Promote/Demote a user
app.post('/api/admin/action', async (c) => {
  const user = c.get('user');
  if (!user || !user.is_admin) return c.text('Forbidden', 403);
  const form = await c.req.parseBody();
  const targetId = String(form.user_id || '');
  const action = String(form.action || '');

  if (targetId === user.id) return c.redirect('/chat.html'); // Prevent banning/demoting yourself

  if (action === 'ban') {
    await c.env.DB.prepare('UPDATE users SET is_banned = 1 WHERE id = ?').bind(targetId).run();
    await c.env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(targetId).run(); // Instant kick!
  } else if (action === 'unban') {
    await c.env.DB.prepare('UPDATE users SET is_banned = 0 WHERE id = ?').bind(targetId).run();
  } else if (action === 'promote') {
    await c.env.DB.prepare('UPDATE users SET is_admin = 1 WHERE id = ?').bind(targetId).run();
  } else if (action === 'demote') {
    await c.env.DB.prepare('UPDATE users SET is_admin = 0 WHERE id = ?').bind(targetId).run();
  }
  return c.redirect('/chat.html');
});


export default app;
