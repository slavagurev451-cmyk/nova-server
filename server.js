const express = require('express');
const cors = require('cors');
const http = require('http');
const { Server } = require('socket.io');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const admin = require('firebase-admin');
const { initDB, run, all, get } = require('./db');

try {
  const sa = require('./serviceAccount.json');
  if (!admin.apps.length) admin.initializeApp({ credential: admin.credential.cert(sa) });
} catch(e) { console.log('FCM init skipped:', e.message); }

async function sendPush(uid, title, body) {
  try {
    const rows = all('SELECT token FROM push_tokens WHERE user_id=?', [uid]);
    const tokens = rows.map(r => r.token).filter(Boolean);
    if (!tokens.length) return;
    await admin.messaging().sendEachForMulticast({ tokens, notification: { title, body } });
  } catch(e) { console.log('push err', e.message); }
}

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: ["http://localhost","https://localhost","capacitor://localhost","*"] }, transports: ["websocket","polling"] });
app.use(cors());
app.use(express.json({ limit: '15mb' }));

const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET || 'nova-super-secret-2026';

function makeToken(u) { return jwt.sign({ id: u.id, role: u.role }, SECRET, { expiresIn: '30d' }); }

function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const t = h.replace('Bearer ', '');
  try { req.user = jwt.verify(t, SECRET); next(); }
  catch { res.status(401).json({ error: 'Не авторизован' }); }
}

app.get('/', (req, res) => res.json({ status: 'ok', name: 'Nova Server' }));
app.get('/api/health', (req, res) => res.json({ ok: true, t: Date.now() }));

app.post('/api/register', async (req, res) => {
  const { nickname, email, password, device_id } = req.body;
  if (!nickname || !email || !password) return res.status(400).json({ error: 'Заполни поля' });
  if (password.length < 4) return res.status(400).json({ error: 'Пароль короткий' });
  const ex = get('SELECT id FROM users WHERE email=? OR nickname=?', [email, nickname]);
  if (ex) return res.status(400).json({ error: 'Email или ник занят' });
  const passHash = bcrypt.hashSync(password, 10);
  run('INSERT INTO users (nickname,email,passHash,device_id,created_at) VALUES (?,?,?,?,?)',
      [nickname, email, passHash, device_id || '', Date.now()]);
  const u = get('SELECT * FROM users WHERE email=?', [email]);
  res.json({ token: makeToken(u), user: { id: u.id, nickname: u.nickname, email: u.email, balance: u.balance, role: u.role } });
});

app.post('/api/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Заполни поля' });
  const u = get('SELECT * FROM users WHERE email=?', [email]);
  if (!u || !bcrypt.compareSync(password, u.passHash)) return res.status(400).json({ error: 'Неверный email или пароль' });
  res.json({ token: makeToken(u), user: { id: u.id, nickname: u.nickname, email: u.email, balance: u.balance, role: u.role } });
});

app.get('/api/me', auth, (req, res) => {
  const u = get('SELECT id,nickname,email,balance,role,avatar,bio,created_at,last_seen FROM users WHERE id=?', [req.user.id]);
  res.json(u);
});

app.get('/api/users/search', auth, (req, res) => {
  const q = (req.query.q || '').trim();
  if (!q) return res.json([]);
  const rows = all('SELECT id,nickname,role,avatar,last_seen FROM users WHERE nickname LIKE ? OR CAST(id AS TEXT) LIKE ? LIMIT 20', ['%' + q + '%', '%' + q + '%']);
  res.json(rows);
});

app.get('/api/chats', auth, (req, res) => {
  try {
    const me = req.user.id;
    const rows = all(`SELECT m.*, u.nickname, u.last_seen, u.id AS uid FROM messages m JOIN users u ON u.id = CASE WHEN m.from_id=? THEN m.to_id ELSE m.from_id END WHERE (m.from_id=? OR m.to_id=?) ORDER BY m.id DESC`, [me, me, me]);
    const seen = new Set();
    const chats = [];
    for (const r of rows) {
      const other = r.from_id === me ? r.to_id : r.from_id;
      if (seen.has(other)) continue;
      seen.add(other);
      const unread = get('SELECT COUNT(*) AS c FROM messages WHERE from_id=? AND to_id=? AND read=0', [other, me]);
      chats.push({ id: other, nickname: r.nickname, last: r.text || (r.audio ? '🎤 Голосовое' : r.media ? '🖼 Файл' : ''), time: r.created_at, unread: (unread && unread.c) || 0 });
    }
    res.json(chats);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/messages/:userId', auth, (req, res) => {
  const other = parseInt(req.params.userId);
  const rows = all(`SELECT * FROM messages WHERE (from_id=? AND to_id=?) OR (from_id=? AND to_id=?) ORDER BY created_at ASC LIMIT 200`, [req.user.id, other, other, req.user.id]);
  res.json(rows);
});

app.post('/api/messages', auth, (req, res) => {
  const { to, text, audio, media, media_type } = req.body;
  if (!to || (!text && !audio && !media)) return res.status(400).json({ error: 'Заполни' });
  const t = String(text || '').slice(0, 4000);
  run('INSERT INTO messages (from_id,to_id,text,audio,media,media_type,created_at) VALUES (?,?,?,?,?,?,?)',
      [req.user.id, to, t, audio || '', media || '', media_type || '', Date.now()]);
  const msg = get('SELECT * FROM messages WHERE from_id=? AND to_id=? ORDER BY id DESC LIMIT 1', [req.user.id, to]);
  sendPush(to, 'Nova', t || (audio ? '🎤 Голосовое' : '🖼 Файл')).catch(() => {});
  io.to('user_' + to).emit('message', msg);
  res.json(msg);
});

app.post('/api/messages/:userId/read', auth, (req, res) => {
  try {
    const me = req.user.id;
    const other = parseInt(req.params.userId);
    run('UPDATE messages SET read=1 WHERE from_id=? AND to_id=? AND read=0', [other, me]);
    res.json({ ok: true });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/push-token', auth, (req, res) => {
  try {
    const uid = req.user.id;
    const { token } = req.body;
    if (!token) return res.status(400).json({ error: 'no token' });
    run('DELETE FROM push_tokens WHERE user_id=? AND token=?', [uid, token]);
    run('INSERT INTO push_tokens (user_id, token) VALUES (?,?)', [uid, token]);
    res.json({ ok: true });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ===== LiveKit токен =====
app.post('/api/livekit/token', auth, async (req, res) => {
  try {
    const { room } = req.body;
    if (!room) return res.status(400).json({ error: 'no room' });
    const { AccessToken } = require('livekit-server-sdk');
    const at = new AccessToken(process.env.LIVEKIT_API_KEY, process.env.LIVEKIT_API_SECRET, { identity: String(req.user.id), ttl: '2h' });
    at.addGrant({ roomJoin: true, room, canPublish: true, canSubscribe: true });
    const token = await at.toJwt();
    res.json({ token, url: process.env.LIVEKIT_URL });
  } catch(e) { res.status(500).json({ error: e.message }); }
});


const calls = new Map();
app.post("/api/call/invite", auth, (req,res)=>{
  const { to, room, video } = req.body;
  if(!to || !room) return res.status(400).json({error:"no to/room"});
  calls.set(Number(to), { from: req.user.id, room, video: !!video, t: Date.now() });
  res.json({ok:true});
});
app.get("/api/call/incoming", auth, (req,res)=>{
  const c = calls.get(req.user.id);
  if(!c || Date.now()-c.t > 60000) return res.json(null);
  res.json(c);
});
app.post("/api/call/end", auth, (req,res)=>{
  const { to } = req.body;
  if(to) calls.delete(Number(to));
  res.json({ok:true});
});

// ===== SOCKET =====
io.use((socket, next)=>{ socket.user = { id: Number(socket.handshake.auth && socket.handshake.auth.userId) || 0 }; next(); });

io.on('connection', (socket) => {
  const uid = socket.user.id;
  socket.join('user_' + uid);
  socket.uid = uid;
  try { run('UPDATE users SET last_seen=? WHERE id=?', [Date.now(), uid]); } catch(e) {}

  socket.on('typing', (d) => { if (d && d.to) io.to('user_' + d.to).emit('typing', { from: uid }); });

  socket.on('call-offer', (d) => { if (d && d.to) io.to('user_' + d.to).emit('call-offer', { ...d, from: uid }); });
  socket.on('call-answer', (d) => { if (d && d.to) io.to('user_' + d.to).emit('call-answer', { ...d, from: uid }); });
  socket.on('call-ice', (d) => { if (d && d.to) io.to('user_' + d.to).emit('call-ice', { ...d, from: uid }); });
  socket.on('call-end', (d) => { if (d && d.to) io.to('user_' + d.to).emit('call-end', { ...d, from: uid }); });
  socket.on('call-reject', (d) => { if (d && d.to) io.to('user_' + d.to).emit('call-reject', { ...d, from: uid }); });

  socket.on('disconnect', () => {
    try { run('UPDATE users SET last_seen=? WHERE id=?', [Date.now(), uid]); } catch(e) {}
  });
});

(async () => {
  try{ const fsx=require("fs"); const pth=require("path").join(__dirname,"nova.db"); if(fsx.existsSync(pth)){ fsx.unlinkSync(pth); console.log("Old nova.db removed"); } }catch(e){ console.log("drop err",e.message); } 
  await initDB();
  server.listen(PORT, () => console.log(`Nova Server: http://localhost:${PORT}`));
})();
