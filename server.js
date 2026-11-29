const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');

// === Безопасная JSON База Данных ===
const DB_PATH = path.join(__dirname, 'database.json');

function loadDB() {
  try {
    if (!fs.existsSync(DB_PATH)) {
      const initial = { rooms: {}, users: {}, entries: {}, nextUserId: 1 };
      fs.writeFileSync(DB_PATH, JSON.stringify(initial, null, 2), 'utf-8');
      return initial;
    }
    return JSON.parse(fs.readFileSync(DB_PATH, 'utf-8'));
  } catch (err) {
    console.error('Ошибка чтения БД:', err.message);
    return { rooms: {}, users: {}, entries: {}, nextUserId: 1 }; // Фолбэк, чтобы не крашить приложение
  }
}

function saveDB(db) {
  try {
    fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2), 'utf-8');
  } catch (err) {
    console.error('Ошибка записи БД:', err.message);
  }
}

app.use(express.json());

// Раздаем статические файлы из папки public
app.use(express.static(path.join(__dirname, 'public')));

// 🔥 КРИТИЧЕСКИ ВАЖНО: Явный маршрут для Health Check Railway
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/health', (req, res) => {
  res.status(200).send('OK');
});

// === Auth Middleware ===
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

// === Register ===
app.post('/api/register', (req, res) => {
  const { name, password } = req.body;
  if (!name || !password) return res.status(400).json({ error: 'Введите имя и пароль' });
  if (name.trim().length < 2) return res.status(400).json({ error: 'Имя слишком короткое' });
  if (password.length < 4) return res.status(400).json({ error: 'Пароль минимум 4 символа' });

  const db = loadDB();
  const existingUser = Object.values(db.users).find(u => u.name === name.trim());
  if (existingUser) return res.status(400).json({ error: 'Такое имя уже занято' });

  const roomId = crypto.randomUUID();
  const code = generateRoomCode();
  const passwordHash = bcrypt.hashSync(password, 10);
  const userId = db.nextUserId++;

  db.rooms[roomId] = { id: roomId, code, createdAt: new Date().toISOString() };
  db.users[userId] = { id: userId, roomId, name: name.trim(), passwordHash, createdAt: new Date().toISOString() };
  
  saveDB(db);

  const token = jwt.sign({ userId, roomId, name: name.trim() }, JWT_SECRET, { expiresIn: '90d' });
  res.json({ token, user: { id: userId, name: name.trim(), roomId, code } });
});

// === Join ===
app.post('/api/join', (req, res) => {
  const { name, password, code } = req.body;
  if (!name || !password || !code) return res.status(400).json({ error: 'Заполните все поля' });
  if (password.length < 4) return res.status(400).json({ error: 'Пароль минимум 4 символа' });

  const db = loadDB();
  const room = Object.values(db.rooms).find(r => r.code === code.trim().toUpperCase());
  if (!room) return res.status(404).json({ error: 'Комната не найдена. Проверьте код.' });

  const usersInRoom = Object.values(db.users).filter(u => u.roomId === room.id);
  if (usersInRoom.length >= 2) return res.status(400).json({ error: 'В комнате уже 2 человека' });

  const existingUser = Object.values(db.users).find(u => u.name === name.trim());
  if (existingUser) return res.status(400).json({ error: 'Такое имя уже занято' });

  const passwordHash = bcrypt.hashSync(password, 10);
  const userId = db.nextUserId++;

  db.users[userId] = { id: userId, roomId: room.id, name: name.trim(), passwordHash, createdAt: new Date().toISOString() };
  saveDB(db);

  const token = jwt.sign({ userId, roomId: room.id, name: name.trim() }, JWT_SECRET, { expiresIn: '90d' });
  res.json({ token, user: { id: userId, name: name.trim(), roomId: room.id, code: room.code } });
});

// === Login ===
app.post('/api/login', (req, res) => {
  const { name, password } = req.body;
  const db = loadDB();
  const user = Object.values(db.users).find(u => u.name === name.trim());
  
  if (!user || !bcrypt.compareSync(password, user.passwordHash)) {
    return res.status(401).json({ error: 'Неверное имя или пароль' });
  }
  
  const room = db.rooms[user.roomId];
  const token = jwt.sign({ userId: user.id, roomId: user.roomId, name: user.name }, JWT_SECRET, { expiresIn: '90d' });
  res.json({ token, user: { id: user.id, name: user.name, roomId: user.roomId, code: room.code } });
});

// === Get Data ===
app.get('/api/data', auth, (req, res) => {
  const db = loadDB();
  const users = Object.values(db.users).filter(u => u.roomId === req.user.roomId).map(u => ({ id: u.id, name: u.name }));
  const entries = Object.values(db.entries).filter(e => {
    const user = db.users[e.userId];
    return user && user.roomId === req.user.roomId;
  }).map(e => ({
    id: e.id,
    user_id: e.userId,
    date: e.date,
    energy: e.energy,
    mood: e.mood,
    note: e.note,
    updated_at: e.updatedAt
  })).sort((a, b) => b.date.localeCompare(a.date));

  const room = db.rooms[req.user.roomId];

  res.json({
    currentUserId: req.user.userId,
    currentUserName: req.user.name,
    roomCode: room.code,
    users,
    entries
  });
});

// === Save Entry ===
app.post('/api/entries', auth, (req, res) => {
  const { date, energy, mood, note } = req.body;
  if (!date || energy == null || mood == null) {
    return res.status(400).json({ error: 'Не все поля заполнены' });
  }
  if (energy < 1 || energy > 10 || mood < 1 || mood > 10) {
    return res.status(400).json({ error: 'Оценка от 1 до 10' });
  }

  const db = loadDB();
  const entryKey = `${req.user.userId}_${date}`;
  
  db.entries[entryKey] = {
    id: entryKey,
    userId: req.user.userId,
    date,
    energy,
    mood,
    note: note || '',
    createdAt: db.entries[entryKey]?.createdAt || new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };
  
  saveDB(db);
  res.json({ success: true });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log('');
  console.log('🐾 Дневник Настроения запущен на порту', PORT);
  console.log('✅ Health check доступен по адресу: /health');
});
