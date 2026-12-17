const fs = require('fs');
const path = require('path');
const initSqlJs = require('sql.js');

const DB_FILE = path.join(__dirname, 'nova.db');
let db;

async function initDB(){
  const SQL = await initSqlJs();
  db = fs.existsSync(DB_FILE) ? new SQL.Database(fs.readFileSync(DB_FILE)) : new SQL.Database();

  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      nickname TEXT UNIQUE, email TEXT UNIQUE, passHash TEXT,
      balance INTEGER DEFAULT 100, role TEXT DEFAULT 'user',
      avatar TEXT DEFAULT '', bio TEXT DEFAULT '', device_id TEXT,
      created_at INTEGER, last_seen INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT, from_id INTEGER, to_id INTEGER,
      text TEXT DEFAULT '', audio TEXT DEFAULT '', media TEXT DEFAULT '',
      media_type TEXT DEFAULT '', read INTEGER DEFAULT 0, created_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS push_tokens (user_id INTEGER, token TEXT);
    CREATE TABLE IF NOT EXISTS reactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id INTEGER,
    user_id INTEGER,
    emoji TEXT,
    created_at INTEGER
  );
  CREATE TABLE IF NOT EXISTS stories (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, text TEXT, created_at INTEGER);
  CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
  `);

  try {
    const cols = all(`PRAGMA table_info(messages)`).map(c => c.name);
    if(!cols.includes('media'))      db.run(`ALTER TABLE messages ADD COLUMN media TEXT DEFAULT ''`);
    if(!cols.includes('expires_at')) db.run(`ALTER TABLE messages ADD COLUMN expires_at INTEGER DEFAULT 0`);
  if(!cols.includes('media_type')) db.run(`ALTER TABLE messages ADD COLUMN media_type TEXT DEFAULT ''`);
    if(!cols.includes('read'))       db.run(`ALTER TABLE messages ADD COLUMN read INTEGER DEFAULT 0`);
  } catch(e){}

  saveDB();
  run("CREATE TABLE IF NOT EXISTS blocks (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, blocked_id INTEGER, created_at INTEGER, UNIQUE(user_id,blocked_id))");

// === indexes for load ===
try{ run("CREATE INDEX IF NOT EXISTS idx_messages_from_to ON messages(from_id,to_id,created_at)"); }catch(e){}
try{ run("CREATE INDEX IF NOT EXISTS idx_messages_to_from ON messages(to_id,from_id,created_at)"); }catch(e){}
try{ run("CREATE INDEX IF NOT EXISTS idx_blocks_user ON blocks(user_id,blocked_id)"); }catch(e){}
try{ run("CREATE INDEX IF NOT EXISTS idx_push_tokens_user ON push_tokens(user_id)"); }catch(e){}
  console.log('Nova DB ok');
}

function saveDB(){ fs.writeFileSync(DB_FILE, Buffer.from(db.export())); }
function run(sql, p=[]){ db.run(sql, p); saveDB(); }
function all(sql, p=[]){ const s=db.prepare(sql); s.bind(p); const r=[]; while(s.step()) r.push(s.getAsObject()); s.free(); return r; }
function get(sql, p=[]){ return all(sql, p)[0] || null; }

module.exports = { initDB, run, all, get, saveDB };

