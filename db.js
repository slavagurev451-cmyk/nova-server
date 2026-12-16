const fs = require('fs');
const path = require('path');
const initSqlJs = require('sql.js');

const DB_FILE = path.join(__dirname, 'nova.db');
let db;

async function initDB(){
  const SQL = await initSqlJs();
  if(fs.existsSync(DB_FILE)){
    db = new SQL.Database(fs.readFileSync(DB_FILE));
  } else {
    db = new SQL.Database();
  }
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      last_seen INTEGER DEFAULT 0,
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      nickname TEXT UNIQUE,
      email TEXT UNIQUE,
      passHash TEXT,
      balance INTEGER DEFAULT 100,
      role TEXT DEFAULT 'user',
      avatar TEXT DEFAULT '',
      bio TEXT DEFAULT '',
      device_id TEXT,
      created_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS messages (
      audio TEXT DEFAULT '',
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      from_id INTEGER,
      to_id INTEGER,
      text TEXT,
      created_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS push_tokens (user_id INTEGER, token TEXT);
      CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT
    );
  `);
  saveDB();
  console.log('✅ Nova DB готова');
}

function saveDB(){
  fs.writeFileSync(DB_FILE, Buffer.from(db.export()));
}

function run(sql, params=[]){ db.run(sql, params); saveDB(); }

function all(sql, params=[]){
  const stmt = db.prepare(sql);
  stmt.bind(params);
  const rows = [];
  while(stmt.step()) rows.push(stmt.getAsObject());
  stmt.free();
  return rows;
}

function get(sql, params=[]){ return all(sql, params)[0] || null; }

module.exports = { initDB, run, all, get, saveDB };
