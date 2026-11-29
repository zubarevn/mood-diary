const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');
const crypto = require('crypto');
const os = require('os');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');

const db = new Database('mood-diary.db');
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS rooms (
    id TEXT PRIMARY KEY,
    code TEXT UNIQUE NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    room_id TEXT NOT NULL,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(room_id) REFERENCES rooms(id)
  );
  CREATE TABLE IF NOT EXISTS entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    date TEXT NOT NULL,
    energy INTEGER NOT NULL,
    mood INTEGER NOT NULL,
    note TEXT DEFAULT '',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id),
    UNIQUE(user_id, date)
  );
`);

app.use(express.json());
app.use(express.static('public'));

function auth(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Нет токена' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Недействительный токен' });
  }
}

function generateRoomCode() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let code = '';
  for (let i = 0; i < 6; i++) code += chars[Math.floor(Math.random() * chars.length)];
  return code;
}

app.post('/api/register', (req, res) => {
  const { name, password } = req.body;
  if (!name || !password) return res.status(400).json({ error: 'Введите имя и пароль' });
  if (name.trim().length < 2) return res.status(400).json({ error: 'Имя слишком короткое' });
  if (password.length < 4) return res.status(400).json({ error: 'Пароль минимум 4 символа' });

  const existingUser = db.prepare('SELECT id FROM users WHERE name = ?').get(name.trim());
  if (existingUser) return res.status(400).json({ error: 'Такое имя уже занято' });

  const roomId = crypto.randomUUID();
  const code = generateRoomCode();
  const passwordHash = bcrypt.hashSync(password, 10);

  try {
    db.prepare('INSERT INTO rooms (id, code) VALUES (?, ?)').run(roomId, code);
    const result = db.prepare('INSERT INTO users (room_id, name, password_hash) VALUES (?, ?, ?)')
      .run(roomId, name.trim(), passwordHash);
    const userId = result.lastInsertRowid;
    const token = jwt.sign({ userId, roomId, name: name.trim() }, JWT_SECRET, { expiresIn: '90d' });
    res.json({ token, user: { id: userId, name: name.trim(), roomId, code } });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Ошибка регистрации' });
  }
});

app.post('/api/join', (req, res) => {
  const { name, password, code } = req.body;
  if (!name || !password || !code) return res.status(400).json({ error: 'Заполните все поля' });
  if (password.length < 4) return res.status(400).json({ error: 'Пароль минимум 4 символа' });

  const room = db.prepare('SELECT * FROM rooms WHERE code = ?').get(code.trim().toUpperCase());
  if (!room) return res.status(404).json({ error: 'Комната не найдена. Проверьте код.' });

  const usersInRoom = db.prepare('SELECT * FROM users WHERE room_id = ?').all(room.id);
  if (usersInRoom.length >= 2) return res.status(400).json({ error: 'В комнате уже 2 человека' });

  const existingUser = db.prepare('SELECT id FROM users WHERE name = ?').get(name.trim());
  if (existingUser) return res.status(400).json({ error: 'Такое имя уже занято' });

  const passwordHash = bcrypt.hashSync(password, 10);
  try {
    const result = db.prepare('INSERT INTO users (room_id, name, password_hash) VALUES (?, ?, ?)')
      .run(room.id, name.trim(), passwordHash);
    const userId = result.lastInsertRowid;
    const token = jwt.sign({ userId, roomId: room.id, name: name.trim() }, JWT_SECRET, { expiresIn: '90d' });
    res.json({ token, user: { id: userId, name: name.trim(), roomId: room.id, code: room.code } });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Ошибка присоединения' });
  }
});

app.post('/api/login', (req, res) => {
  const { name, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE name = ?').get(name.trim());
  if (!user || !bcrypt.compareSync(password, user.password_hash)) {
    return res.status(401).json({ error: 'Неверное имя или пароль' });
  }
  const room = db.prepare('SELECT * FROM rooms WHERE id = ?').get(user.room_id);
  const token = jwt.sign(
    { userId: user.id, roomId: user.room_id, name: user.name },
    JWT_SECRET,
    { expiresIn: '90d' }
  );
  res.json({ token, user: { id: user.id, name: user.name, roomId: user.room_id, code: room.code } });
});

app.get('/api/data', auth, (req, res) => {
  const users = db.prepare('SELECT id, name FROM users WHERE room_id = ?').all(req.user.roomId);
  const entries = db.prepare(`
    SELECT e.id, e.user_id, e.date, e.energy, e.mood, e.note, e.updated_at, u.name as user_name
    FROM entries e
    JOIN users u ON e.user_id = u.id
    WHERE u.room_id = ?
    ORDER BY e.date DESC
  `).all(req.user.roomId);

  const room = db.prepare('SELECT code FROM rooms WHERE id = ?').get(req.user.roomId);

  res.json({
    currentUserId: req.user.userId,
    currentUserName: req.user.name,
    roomCode: room.code,
    users,
    entries
  });
});

app.post('/api/entries', auth, (req, res) => {
  const { date, energy, mood, note } = req.body;
  if (!date || energy == null || mood == null) {
    return res.status(400).json({ error: 'Не все поля заполнены' });
  }
  if (energy < 1 || energy > 10 || mood < 1 || mood > 10) {
    return res.status(400).json({ error: 'Оценка от 1 до 10' });
  }

  try {
    db.prepare(`
      INSERT INTO entries (user_id, date, energy, mood, note)
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(user_id, date) DO UPDATE SET
        energy = excluded.energy,
        mood = excluded.mood,
        note = excluded.note,
        updated_at = CURRENT_TIMESTAMP
    `).run(req.user.userId, date, energy, mood, note || '');
    res.json({ success: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Ошибка сохранения' });
  }
});

function getLocalIPs() {
  const interfaces = os.networkInterfaces();
  const ips = [];
  for (const name of Object.keys(interfaces)) {
    for (const iface of interfaces[name]) {
      if (iface.family === 'IPv4' && !iface.internal) ips.push(iface.address);
    }
  }
  return ips;
}

app.listen(PORT, '0.0.0.0', () => {
  console.log('');
  console.log('🐾 Дневник Настроения запущен!');
  console.log(`   Локально:   http://localhost:${PORT}`);
  const ips = getLocalIPs();
  ips.forEach(ip => {
    console.log(`   В сети:     http://${ip}:${PORT}  ← откройте это на телефоне`);
  });
  console.log('');
});
