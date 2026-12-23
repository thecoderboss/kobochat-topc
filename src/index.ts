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

// Auto-login middleware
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

app.get('/api/me', (c) => c.json({ user: c.get('user') }));

// Sign In / Sign Up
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

app.post('/api/logout', async (c) => {
  const token = getCookie(c, 'auth_token');
  if (token) await c.env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await hashText(token)).run();
  deleteCookie(c, 'auth_token', { path: '/' });
  return c.redirect('/');
});

// Get all rooms (General + user's Private Chats) & Friends list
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

// Start a Private Chat with another user
app.post('/api/rooms/create', async (c) => {
  const user = c.get('user');
  if (!user) return c.redirect('/');

  const form = await c.req.parseBody();
  const targetUsername = String(form.username || '').trim();
  const target = await c.env.DB.prepare('SELECT id, username FROM users WHERE username = ?')
    .bind(targetUsername).first<{ id: string; username: string }>();

  if (!target || target.id === user.id) {
    return c.redirect('/chat.html?error=User+not+found');
  }

  // Check if a 1-on-1 DM already exists between these two users
  const existing = await c.env.DB.prepare(
    `SELECT r.id FROM rooms r
     JOIN room_members m1 ON r.id = m1.room_id AND m1.user_id = ?
     JOIN room_members m2 ON r.id = m2.room_id AND m2.user_id = ?
     WHERE r.is_private = 1`
  ).bind(user.id, target.id).first<{ id: string }>();

  if (existing) {
    return c.redirect('/chat.html?room=' + existing.id);
  }

  const roomId = crypto.randomUUID();
  const roomName = `${user.username} & ${target.username}`;
  await c.env.DB.prepare('INSERT INTO rooms (id, name, is_private) VALUES (?, ?, 1)').bind(roomId, roomName).run();
  await c.env.DB.prepare('INSERT INTO room_members (room_id, user_id) VALUES (?, ?), (?, ?)')
    .bind(roomId, user.id, roomId, target.id).run();

  return c.redirect('/chat.html?room=' + roomId);
});

// Send or Accept Friend Request
app.post('/api/friends/add', async (c) => {
  const user = c.get('user');
  if (!user) return c.redirect('/');

  const form = await c.req.parseBody();
  const targetUsername = String(form.username || '').trim();
  const target = await c.env.DB.prepare('SELECT id FROM users WHERE username = ?')
    .bind(targetUsername).first<{ id: string }>();

  if (!target || target.id === user.id) {
    return c.redirect('/chat.html?error=User+not+found');
  }

  // Check if they already sent us a request -> auto-accept!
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
  const friendId = String(form.friend_id || '');
  await c.env.DB.prepare("UPDATE friends SET status = 'accepted' WHERE user_id = ? AND friend_id = ?")
    .bind(friendId, user.id).run();
  return c.redirect('/chat.html');
});

// Get messages for a room (verifies private membership!)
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
    'SELECT id, username, body, created_at FROM messages WHERE room_id = ? ORDER BY created_at DESC LIMIT 35'
  ).bind(roomId).all();

  return c.json((results || []).reverse());
});

// Send message to a room
app.post('/api/send', async (c) => {
  const user = c.get('user');
  if (!user) return c.redirect('/');

  const form = await c.req.parseBody();
  const roomId = String(form.room_id || 'general');
  const body = String(form.body || '').trim();

  if (roomId !== 'general') {
    const member = await c.env.DB.prepare('SELECT 1 FROM room_members WHERE room_id = ? AND user_id = ?')
      .bind(roomId, user.id).first();
    if (!member) return c.text('Access denied', 403);
  }

  if (body) {
    await c.env.DB.prepare('INSERT INTO messages (id, room_id, username, body, created_at) VALUES (?, ?, ?, ?, ?)')
      .bind(crypto.randomUUID(), roomId, user.username, body.slice(0, 500), Date.now()).run();
  }
  return c.redirect('/chat.html?room=' + encodeURIComponent(roomId));
});

export default app;
