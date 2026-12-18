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

async function sendPush(uid, title, body, data) {
  try {
    const rows = all('SELECT token FROM push_tokens WHERE user_id=?', [uid]);
    const tokens = rows.map(r => r.token).filter(Boolean);
    if (!tokens.length) return;
    const __isCall = data && data.type === "call";
    await admin.messaging().sendEachForMulticast({
      tokens,
      notification: { title, body },
      data: data || {},
      android: __isCall ? { priority: "high", notification: { channelId: "call", sound: "default", importance: "max", visibility: "public" } } : { priority: "high", notification: { channelId: "default" } }
    });
  } catch(e) { console.log('push err', e.message); }
}

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: ["http://localhost","https://localhost","capacitor://localhost","*"] }, transports: ["websocket","polling"] });
// === Redis adapter (only if REDIS_URL is set) ===
if(process.env.REDIS_URL){
  try{
    const { createAdapter } = require("@socket.io/redis-adapter");
    const { createClient } = require("redis");
    const pub = createClient({ url: process.env.REDIS_URL });
    const sub = pub.duplicate();
    Promise.all([pub.connect(), sub.connect()]).then(()=>{
      io.adapter(createAdapter(pub, sub));
      console.log("Redis adapter connected");
    }).catch(e=>console.log("Redis adapter err", e.message));
  }catch(e){ console.log("Redis adapter init err", e.message); }
} else {
  console.log("No REDIS_URL — single instance mode");
}

app.use(cors());
app.use(express.json({ limit: '15mb' }));
// === api rate-limit + log ===
app.use((req, res, next) => {
  try{
    const t0 = Date.now();
    res.on("finish", () => {
      if(req.path && req.path.startsWith("/api") && !req.path.startsWith("/api/health")){
        const ms = Date.now() - t0;
        if(res.statusCode >= 400 || ms > 800) console.log("[api]", req.method, req.path, res.statusCode, ms+"ms");
      }
    });
    if(req.path && req.path.startsWith("/api") && !req.path.startsWith("/api/health")){
      const ip = req.ip || "unknown";
      if(!__rateLimit("api:"+ip, 300, 60000)) return res.status(429).json({ error: "Слишком много запросов" });
    }
  }catch(e){}
  next();
});


const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET || 'nova-super-secret-2026';

function makeToken(u) { return jwt.sign({ id: u.id, role: u.role }, SECRET, { expiresIn: '30d' }); }
// === simple in-memory cache (TTL) for load ===
const __cache = new Map();
function __cacheGet(k){ const v=__cache.get(k); if(!v) return null; if(v.exp < Date.now()){ __cache.delete(k); return null; } return v.val; }
function __cacheSet(k, val, ttlMs){ __cache.set(k, { val, exp: Date.now() + (ttlMs||5000) }); if(__cache.size>2000) __cache.clear(); }

// === rate limit (in-memory) + login fail block ===
const __rl = new Map();
function __rateLimit(key, max, windowMs){
  const now=Date.now();
  let a=__rl.get(key)||[];
  a=a.filter(t=>now-t<windowMs);
  a.push(now);
  __rl.set(key, a);
  if(__rl.size>5000) __rl.clear();
  return a.length<=max;
}
const __loginFails = new Map();
function __failKey(req){ return (req.ip||"") + "|" + ((req.body&&req.body.email)||""); }


function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const t = h.replace('Bearer ', '');
  try { req.user = jwt.verify(t, SECRET); next(); }
  catch { res.status(401).json({ error: 'Не авторизован' }); }
}

app.get('/', (req, res) => res.json({ status: 'ok', name: 'Nova Server' }));
app.get('/api/health', (req, res) => res.json({ ok: true, uptime: Math.round(process.uptime()), mem: Math.round(process.memoryUsage().rss/1048576), sockets: (typeof io !== "undefined" && io.engine) ? io.engine.clientsCount : 0, t: Date.now() }));

app.post('/api/register', async (req, res) => {
  const __ipr = req.ip || "unknown";
  if(!__rateLimit("reg:"+__ipr, 10, 60000)) return res.status(429).json({ error: 'Слишком много попыток регистрации.' });
  const { nickname, email, password, device_id } = req.body;
  if (!nickname || !email || !password) return res.status(400).json({ error: 'Заполни поля' });
  if (password.length < 4) return res.status(400).json({ error: 'Пароль короткий' });
  const ex = get('SELECT id FROM users WHERE email=? OR nickname=?', [email, nickname]);
  if (ex) return res.status(400).json({ error: 'Email или ник занят' });
  const passHash = bcrypt.hashSync(password, 10);
  run('INSERT INTO users (nickname,email,passHash,device_id,created_at) VALUES (?,?,?,?,?)',
      [nickname, email, passHash, device_id || '', Date.now()]);
  const u = get('SELECT * FROM users WHERE email=?', [email]);
  try{ __loginFails.delete(__failKey(req)); }catch(e){}
  res.json({ token: makeToken(u), user: { id: u.id, nickname: u.nickname, email: u.email, balance: u.balance, role: u.role } });
});

app.post('/api/login', (req, res) => {
  const __ip = req.ip || "unknown";
  if(!__rateLimit("login:"+__ip, 20, 60000)) return res.status(429).json({ error: 'Слишком много попыток. Попробуйте позже.' });
  const __fk = __failKey(req);
  const __f = __loginFails.get(__fk) || { n:0, until:0 };
  if(__f.until > Date.now()) return res.status(429).json({ error: 'Слишком много неудачных попыток. Подождите.' });
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Заполни поля' });
  const u = get('SELECT * FROM users WHERE email=?', [email]);
  if (!u || !bcrypt.compareSync(password, u.passHash)){
    const __c = (__loginFails.get(__fk)||{n:0,until:0}); __c.n++; if(__c.n>=10){ __c.until = Date.now()+5*60000; __c.n=0; } __loginFails.set(__fk, __c);
    return res.status(400).json({ error: 'Неверный email или пароль' });
  }
  res.json({ token: makeToken(u), user: { id: u.id, nickname: u.nickname, email: u.email, balance: u.balance, role: u.role } });
});

app.get('/api/me', auth, (req, res) => {
  const ck = "me:" + req.user.id;
  const cv = __cacheGet(ck);
  if(cv) return res.json(cv);
  const u = get('SELECT id,nickname,email,balance,role,avatar,bio,created_at,last_seen FROM users WHERE id=?', [req.user.id]);
  __cacheSet(ck, u, 3000);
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
  const rows = all(`SELECT * FROM messages WHERE ((from_id=? AND to_id=?) OR (from_id=? AND to_id=?)) AND (expires_at=0 OR expires_at>?) ORDER BY created_at ASC LIMIT 200`, [req.user.id, other, other, req.user.id, Date.now()]);
  res.json(rows);
});

app.post('/api/messages', auth, (req, res) => {
  /* self-chat allowed (Избранное) */
  const { to, text, audio, media, media_type, ttl } = req.body;
  if (!to || (!text && !audio && !media)) return res.status(400).json({ error: 'Заполни' });
  const t = String(text || '').slice(0, 4000);
  const expiresAt = (ttl && ttl>0) ? (Date.now()+ttl*1000) : 0;
    run('INSERT INTO messages (from_id,to_id,text,audio,media,media_type,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?)',
      [req.user.id, to, t, audio || '', media || '', media_type || '', Date.now(), expiresAt]);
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
    try{ const __u=get("SELECT nickname FROM users WHERE id=?",[req.user.id]); const __n=__u&&__u.nickname?__u.nickname:("Пользователь #"+req.user.id); sendPush(Number(to), "Входящий звонок", __n + (video?" 📹":" 📞"), { type:"call", room:String(room||""), video: video?"1":"0", from:String(req.user.id) }).catch(()=>{}); }catch(e){}
  res.json({ok:true});
});
app.get("/api/call/incoming", auth, (req,res)=>{
  const c = calls.get(req.user.id);
  if(c && (Date.now() - (c.t||0) > 60000)){ calls.delete(req.user.id); return res.json(null); }
  if(!c || Date.now()-c.t > 60000) return res.json(null);
  res.json(c);
});
app.post("/api/call/end", auth, (req,res)=>{
  try{
    const { to } = req.body;
    const me = req.user.id;
    const toId = Number(to);
    // кто звонил (from) — берём из активного вызова до удаления
    const active = calls.get(toId) || calls.get(me) || null;
    const fromId = active && active.from ? Number(active.from) : null;
    if(toId) calls.delete(toId);
    try{ calls.delete(me); }catch(e){}
    // шлём call-end обоим (кроме себя), чтобы сброс доходил до второго
    try{
      if(toId && toId !== me) io.to("user_"+toId).emit("call-end", { from: me });
      if(fromId && fromId !== me) io.to("user_"+fromId).emit("call-end", { from: me });
    }catch(e){}
    res.json({ok:true});
  }catch(e){ res.status(500).json({error:e.message}); }
});

app.post("/api/avatar", auth, (req,res)=>{
  try{ const { avatar } = req.body; if(!avatar) return res.status(400).json({error:"no avatar"}); run("UPDATE users SET avatar=? WHERE id=?", [avatar, req.user.id]); res.json({ok:true}); }catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/groups", auth, (req,res)=>{
  try{ const { name, members } = req.body; if(!name || !Array.isArray(members)) return res.status(400).json({error:"no name/members"}); run("INSERT INTO groups (name, owner) VALUES (?,?)", [name, req.user.id]); const g=get("SELECT * FROM groups ORDER BY id DESC LIMIT 1"); for(const m of members){ run("INSERT INTO group_members (group_id, user_id) VALUES (?,?)", [g.id, m]); } res.json(g); }catch(e){ res.status(500).json({error:e.message}); }
});
app.get("/api/groups", auth, (req,res)=>{
  try{ const rows=all("SELECT g.* FROM groups g JOIN group_members m ON m.group_id=g.id WHERE m.user_id=?", [req.user.id]); res.json(rows); }catch(e){ res.status(500).json({error:e.message}); }
});
app.delete("/api/messages/:id", auth, (req,res)=>{
  try{ const id=parseInt(req.params.id); run("DELETE FROM messages WHERE id=? AND from_id=?", [id, req.user.id]); res.json({ok:true}); }catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/messages/:id/edit", auth, (req,res)=>{
  try{ const id=parseInt(req.params.id); const { text } = req.body; if(!text) return res.status(400).json({error:"no text"}); run("UPDATE messages SET text=? WHERE id=? AND from_id=?", [text, id, req.user.id]); res.json({ok:true}); }catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/messages/:id/react", auth, (req,res)=>{
  try{ const id=parseInt(req.params.id); const { emoji } = req.body; run("INSERT INTO reactions (message_id, user_id, emoji) VALUES (?,?,?)", [id, req.user.id, emoji||"❤️"]); res.json({ok:true}); }catch(e){ res.status(500).json({error:e.message}); }
});

app.post("/api/stories", auth, (req,res)=>{
  try{ const { text } = req.body; if(!text) return res.status(400).json({error:"no text"}); run("INSERT INTO stories (user_id, text, created_at) VALUES (?,?,?)", [req.user.id, String(text).slice(0,200), Date.now()]); res.json({ok:true}); }catch(e){ res.status(500).json({error:e.message}); }
});
app.get("/api/stories", auth, (req,res)=>{
  try{ const since=Date.now()-24*60*60*1000; const rows=all("SELECT s.*, u.nickname FROM stories s JOIN users u ON u.id=s.user_id WHERE s.created_at>? ORDER BY s.created_at DESC", [since]); res.json(rows); }catch(e){ res.status(500).json({error:e.message}); }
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
  setInterval(()=>{ try{ run('DELETE FROM messages WHERE expires_at>0 AND expires_at<=?',[Date.now()]); }catch(e){} },60000);

app.post("/api/block", auth, (req,res)=>{
  try{ __cache.clear(); }catch(e){}
  try{
    const me=req.user.id; const { userId, action } = req.body || {};
    const u=parseInt(userId);
    if(!u || u===me) return res.status(400).json({error:"bad user"});
    if(action==="unblock"){ run("DELETE FROM blocks WHERE user_id=? AND blocked_id=?",[me,u]); return res.json({ok:true}); }
    run("INSERT OR IGNORE INTO blocks (user_id,blocked_id,created_at) VALUES (?,?,?)",[me,u,Date.now()]);
    res.json({ok:true});
  }catch(e){ res.status(500).json({error:e.message}); }
});
app.get("/api/blocks", auth, (req,res)=>{
  try{ res.json(all("SELECT blocked_id FROM blocks WHERE user_id=?",[req.user.id])); }
  catch(e){ res.status(500).json({error:e.message}); }
});


// calls timeout cleanup (каждые 30 сек)
setInterval(()=>{ try{ const now=Date.now(); for(const [k,v] of calls){ if(!v || now-(v.t||0)>60000) calls.delete(k); } }catch(e){} },30000);

// === Google Sign-In (verify idToken) ===
const { OAuth2Client } = require("google-auth-library");
const GOOGLE_WEB_CLIENT_ID = "884062066684-dj46nsa2lu5n920h4iakfhl70sp46ha3.apps.googleusercontent.com";
const googleClient = new OAuth2Client(GOOGLE_WEB_CLIENT_ID);

app.post("/api/auth/google", async (req, res) => {
  try {
    const idToken = req.body && (req.body.idToken || req.body.id_token || req.body.token);
    if(!idToken) return res.status(400).json({ error: "Нет idToken" });
    const ticket = await googleClient.verifyIdToken({ idToken, audience: GOOGLE_WEB_CLIENT_ID });
    const payload = ticket.getPayload() || {};
    const email = payload.email;
    const sub = payload.sub;
    const name = payload.name || (email ? email.split("@")[0] : "user");
    const picture = payload.picture || "";
    if(!email) return res.status(400).json({ error: "Нет email в Google-токене" });

    let u = get("SELECT * FROM users WHERE email=?", [email]);
    if(!u){
      // создать нового (без пароля — вход только через Google)
      const passHash = "google:" + sub; // заглушка, пароль не используется
      run("INSERT INTO users (email, nickname, passHash, role, balance, created_at) VALUES (?,?,?,?,?,?)", [email, name, passHash, "user", 100, Date.now()]);
      u = get("SELECT * FROM users WHERE email=?", [email]);
    }
    // обновить ник/аватар, если пустые
    try{
      if(u && (!u.nickname || u.nickname === "user") && name) run("UPDATE users SET nickname=? WHERE id=?", [name, u.id]);
    }catch(e){}

    const token = makeToken(u);
    res.json({ token, user: { id: u.id, nickname: u.nickname, email: u.email, balance: u.balance, role: u.role } });
  } catch(e) {
    res.status(401).json({ error: "Google auth failed: " + e.message });
  }
});

server.listen(PORT, () => console.log(`Nova Server: http://localhost:${PORT}`));
})();
