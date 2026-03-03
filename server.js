const express = require('express');
const http = require('http');
const { WebSocketServer } = require('ws');
const bcrypt = require('bcrypt');
const Database = require('better-sqlite3');
const { v4: uuidv4 } = require('uuid');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

const app = express();
const server = http.createServer(app);
const wss = new WebSocketServer({ server });

const PORT = process.env.PORT || 3000;
const UPLOADS_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR);

// Database setup
const db = new Database('chat.db');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    avatar TEXT DEFAULT '😊',
    created_at INTEGER DEFAULT (strftime('%s','now'))
  );
  CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    sender_id TEXT NOT NULL,
    sender_name TEXT NOT NULL,
    room TEXT NOT NULL,
    type TEXT DEFAULT 'chat',
    text TEXT,
    url TEXT,
    created_at INTEGER DEFAULT (strftime('%s','now'))
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    created_at INTEGER DEFAULT (strftime('%s','now'))
  );
`);

// Multer for file uploads
const storage = multer.diskStorage({
  destination: UPLOADS_DIR,
  filename: (req, file, cb) => {
    cb(null, Date.now() + path.extname(file.originalname));
  }
});
const upload = multer({ storage, limits: { fileSize: 10 * 1024 * 1024 } });

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(UPLOADS_DIR));

// AUTH ROUTES
app.post('/api/register', async (req, res) => {
  const { username, password, avatar } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Username dan password diperlukan' });
  if (username.length < 3) return res.status(400).json({ error: 'Username minimum 3 huruf' });
  if (password.length < 6) return res.status(400).json({ error: 'Password minimum 6 aksara' });
  
  const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
  if (existing) return res.status(400).json({ error: 'Username sudah diambil' });
  
  const hash = await bcrypt.hash(password, 10);
  const id = uuidv4();
  const avi = avatar || '😊';
  db.prepare('INSERT INTO users (id, username, password, avatar) VALUES (?, ?, ?, ?)').run(id, username, hash, avi);
  
  const token = uuidv4();
  db.prepare('INSERT INTO sessions (token, user_id) VALUES (?, ?)').run(token, id);
  
  res.json({ token, user: { id, username, avatar: avi } });
});

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!user) return res.status(401).json({ error: 'Username tidak wujud' });
  
  const ok = await bcrypt.compare(password, user.password);
  if (!ok) return res.status(401).json({ error: 'Password salah' });
  
  const token = uuidv4();
  db.prepare('INSERT INTO sessions (token, user_id) VALUES (?, ?)').run(token, user.id);
  
  res.json({ token, user: { id: user.id, username: user.username, avatar: user.avatar } });
});

app.post('/api/upload', upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file' });
  res.json({ url: '/uploads/' + req.file.filename });
});

app.get('/api/history/:room', (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  const session = db.prepare('SELECT user_id FROM sessions WHERE token = ?').get(token);
  if (!session) return res.status(401).json({ error: 'Session tidak sah' });
  
  const msgs = db.prepare('SELECT * FROM messages WHERE room = ? ORDER BY created_at DESC LIMIT 100').all(req.params.room);
  res.json(msgs.reverse());
});

// Serve main app
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// WebSocket
const clients = new Map(); // ws -> { userId, username, avatar, room }

function validateToken(token) {
  const session = db.prepare('SELECT s.user_id, u.username, u.avatar FROM sessions s JOIN users u ON s.user_id = u.id WHERE s.token = ?').get(token);
  return session;
}

function getOnlineUsers(room) {
  const users = [];
  clients.forEach((info) => {
    if (info.room === room) users.push({ username: info.username, avatar: info.avatar });
  });
  return users;
}

function broadcastToRoom(room, msg, excludeWs = null) {
  clients.forEach((info, ws) => {
    if (info.room === room && ws !== excludeWs && ws.readyState === 1) {
      ws.send(JSON.stringify(msg));
    }
  });
}

wss.on('connection', (ws) => {
  ws.on('message', (data) => {
    let msg;
    try { msg = JSON.parse(data); } catch { return; }

    if (msg.type === 'auth') {
      const user = validateToken(msg.token);
      if (!user) { ws.send(JSON.stringify({ type: 'error', text: 'Token tidak sah' })); return; }
      clients.set(ws, { userId: user.user_id, username: user.username, avatar: user.avatar, room: msg.room || 'general' });
      
      ws.send(JSON.stringify({ type: 'authed', username: user.username }));
      
      // Notify room
      const info = clients.get(ws);
      broadcastToRoom(info.room, { type: 'system', text: `${info.username} telah masuk 👋`, ts: Date.now() });
      
      // Send online users to all in room
      broadcastToRoom(info.room, { type: 'online', users: getOnlineUsers(info.room) });
      ws.send(JSON.stringify({ type: 'online', users: getOnlineUsers(info.room) }));
      return;
    }

    if (msg.type === 'join_room') {
      const info = clients.get(ws);
      if (!info) return;
      const oldRoom = info.room;
      info.room = msg.room;
      broadcastToRoom(oldRoom, { type: 'online', users: getOnlineUsers(oldRoom) });
      broadcastToRoom(msg.room, { type: 'system', text: `${info.username} telah masuk 👋`, ts: Date.now() });
      broadcastToRoom(msg.room, { type: 'online', users: getOnlineUsers(msg.room) });
      ws.send(JSON.stringify({ type: 'online', users: getOnlineUsers(msg.room) }));
      return;
    }

    if (msg.type === 'chat' || msg.type === 'image' || msg.type === 'audio') {
      const info = clients.get(ws);
      if (!info) return;
      
      const id = uuidv4();
      const chatMsg = {
        id, type: msg.type,
        sender_id: info.userId,
        sender_name: info.username,
        avatar: info.avatar,
        room: info.room,
        text: msg.text || '',
        url: msg.url || '',
        ts: Date.now()
      };
      
      db.prepare('INSERT INTO messages (id, sender_id, sender_name, room, type, text, url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(
        id, info.userId, info.username, info.room, msg.type, msg.text || '', msg.url || '', Math.floor(Date.now()/1000)
      );
      
      broadcastToRoom(info.room, chatMsg);
      ws.send(JSON.stringify(chatMsg));
      return;
    }

    if (msg.type === 'typing') {
      const info = clients.get(ws);
      if (!info) return;
      broadcastToRoom(info.room, { type: 'typing', username: info.username, active: msg.active }, ws);
    }
  });

  ws.on('close', () => {
    const info = clients.get(ws);
    if (info) {
      clients.delete(ws);
      broadcastToRoom(info.room, { type: 'system', text: `${info.username} telah keluar`, ts: Date.now() });
      broadcastToRoom(info.room, { type: 'online', users: getOnlineUsers(info.room) });
    }
  });
});

server.listen(PORT, () => {
  console.log(`✅ OnlineChat running on port ${PORT}`);
});
