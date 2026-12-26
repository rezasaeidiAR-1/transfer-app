require('dotenv').config();
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

app.use(session({
  secret: process.env.SESSION_SECRET || 'secret-key',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, maxAge: 24 * 60 * 60 * 1000 }
}));

const db = new sqlite3.Database('./database.sqlite');
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    phone TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    approved INTEGER DEFAULT 0
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    type TEXT NOT NULL,
    destination TEXT NOT NULL,
    recipient_name TEXT NOT NULL,
    amount INTEGER NOT NULL,
    mobile TEXT,
    status TEXT DEFAULT 'در انتظار بررسی',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);
});

async function inquiryAccountName(type, destination) {
  if (!process.env.BANK_API_KEY) {
    return "نام استعلام‌شده (حالت تستی)";
  }
  try {
    const response = await fetch(process.env.BANK_API_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${process.env.BANK_API_KEY}`
      },
      body: JSON.stringify({ type, destination })
    });
    const data = await response.json();
    return data.ownerName || data.name || null;
  } catch (err) {
    console.error("خطا در استعلام بانکی:", err);
    return null;
  }
}

async function sendSMS(receptor, messageText) {
  if (!receptor) return;
  if (!process.env.SMS_API_URL || process.env.SMS_API_URL.includes('YOUR_KEY')) {
    console.log(`[تست پیامک به ${receptor}]: ${messageText}`);
    return;
  }
  try {
    const params = new URLSearchParams({
      receptor: receptor,
      sender: process.env.SMS_SENDER,
      message: messageText
    });
    await fetch(`${process.env.SMS_API_URL}?${params.toString()}`, { method: 'GET' });
  } catch (err) {
    console.error("خطا در ارسال پیامک:", err);
  }
}

function requireUser(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'لطفاً ابتدا وارد شوید' });
  next();
}

function requireAdmin(req, res, next) {
  if (!req.session.isAdmin) return res.status(403).json({ error: 'دسترسی غیرمجاز' });
  next();
}

app.post('/api/inquiry', requireUser, async (req, res) => {
  const { type, destination } = req.body;
  const cleanDest = String(destination || '').replace(/\s+/g, '').toUpperCase();

  if (type === 'card' && !/^\d{16}$/.test(cleanDest)) {
    return res.status(400).json({ error: 'شماره کارت باید ۱۶ رقم باشد' });
  }
  if (type === 'iban' && !/^IR\d{24}$/.test(cleanDest)) {
    return res.status(400).json({ error: 'شماره شبا باید با IR شروع شده و ۲۶ کاراکتر باشد' });
  }

  const ownerName = await inquiryAccountName(type, cleanDest);
  if (!ownerName) {
    return res.status(400).json({ error: 'امکان استعلام مشخصات وجود ندارد' });
  }
  res.json({ ownerName });
});

app.post('/api/register', async (req, res) => {
  const { name, phone, password, inviteCode } = req.body;
  if (inviteCode !== process.env.INVITE_CODE) {
    return res.status(400).json({ error: 'کد دعوت نامعتبر است' });
  }
  if (!password || password.length < 8) {
    return res.status(400).json({ error: 'رمز عبور باید حداقل ۸ کاراکتر باشد' });
  }
  const hash = await bcrypt.hash(password, 10);
  db.run(
    `INSERT INTO users (name, phone, password) VALUES (?, ?, ?)`,
    [name.trim(), phone.trim(), hash],
    function (err) {
      if (err) return res.status(400).json({ error: 'این شماره موبایل قبلاً ثبت شده است' });
      res.json({ message: 'ثبت‌نام انجام شد. منتظر تأیید مدیر بمانید.' });
    }
  );
});

app.post('/api/login', (req, res) => {
  const { phone, password } = req.body;
  db.get(`SELECT * FROM users WHERE phone = ?`, [phone.trim()], async (err, user) => {
    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(400).json({ error: 'شماره موبایل یا رمز عبور اشتباه است' });
    }
    if (!user.approved) {
      return res.status(403).json({ error: 'حساب شما هنوز توسط مدیر تأیید نشده است' });
    }
    req.session.userId = user.id;
    req.session.isAdmin = false;
    res.json({ name: user.name });
  });
});

app.post('/api/admin/login', (req, res) => {
  if (req.body.password !== process.env.ADMIN_PASSWORD) {
    return res.status(401).json({ error: 'رمز عبور مدیر اشتباه است' });
  }
  req.session.isAdmin = true;
  res.json({ message: 'ورود مدیر موفق بود' });
});

app.post('/api/requests', requireUser, (req, res) => {
  const { type, destination, recipientName, amount, mobile } = req.body;
  if (!destination || !recipientName || !amount || Number(amount) <= 0) {
    return res.status(400).json({ error: 'لطفاً تمام فیلدهای ضروری را صحیح پر کنید' });
  }
  db.run(
    `INSERT INTO requests (user_id, type, destination, recipient_name, amount, mobile)
     VALUES (?, ?, ?, ?, ?, ?)`,
    [req.session.userId, type, destination, recipientName, Number(amount), mobile || null],
    function (err) {
      if (err) return res.status(500).json({ error: 'خطا در ثبت درخواست' });
      res.json({ message: 'درخواست با موفقیت ثبت شد', id: this.lastID });
    }
  );
});

app.get('/api/my-requests', requireUser, (req, res) => {
  db.all(
    `SELECT * FROM requests WHERE user_id = ? ORDER BY id DESC`,
    [req.session.userId],
    (err, rows) => res.json(rows || [])
  );
});

app.get('/api/admin/users', requireAdmin, (req, res) => {
  db.all(`SELECT id, name, phone, approved FROM users ORDER BY id DESC`, (err, rows) => {
    res.json(rows || []);
  });
});

app.post('/api/admin/users/:id/approve', requireAdmin, (req, res) => {
  db.run(`UPDATE users SET approved = 1 WHERE id = ?`, [req.params.id], function () {
    res.json({ message: 'کاربر تأیید شد' });
  });
});

app.get('/api/admin/requests', requireAdmin, (req, res) => {
  db.all(
    `SELECT r.*, u.name AS user_name, u.phone AS user_phone
     FROM requests r JOIN users u ON r.user_id = u.id
     ORDER BY r.id DESC`,
    (err, rows) => res.json(rows || [])
  );
});

app.post('/api/admin/requests/:id/status', requireAdmin, (req, res) => {
  const { status } = req.body;
  const reqId = req.params.id;

  db.get(
    `SELECT r.*, u.phone AS user_phone FROM requests r
     JOIN users u ON r.user_id = u.id WHERE r.id = ?`,
    [reqId],
    (err, row) => {
      if (!row) return res.status(404).json({ error: 'درخواست یافت نشد' });

      db.run(`UPDATE requests SET status = ? WHERE id = ?`, [status, reqId], async () => {
        if (status === 'انجام‌شده') {
          const formattedAmount = Number(row.amount).toLocaleString('fa-IR');
          const msg = `مبلغ ${formattedAmount} ریال به ${row.recipient_name} (شماره ${row.destination.slice(-4)}****) واریز شد. کد پیگیری: ${row.id}`;

          if (row.mobile) await sendSMS(row.mobile, msg);
          if (row.user_phone && row.user_phone !== row.mobile) {
            await sendSMS(row.user_phone, msg);
          }
        }
        res.json({ message: 'وضعیت به‌روزرسانی شد' + (status === 'انجام‌شده' ? ' و پیامک ارسال گردید' : '') });
      });
    }
  );
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(() => res.json({ message: 'خروج انجام شد' }));
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
