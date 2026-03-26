import express from 'express';
import cors from 'cors';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import nodemailer from 'nodemailer';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// ── Config ──────────────────────────────────────────────────────────────────
const PORT = 3001;
const JWT_SECRET = 'rasell_jwt_secret_pdpa_2562_thailand';

let smtpConfig = null;
const configPath = path.join(__dirname, 'config.json');
if (existsSync(configPath)) {
  try { smtpConfig = JSON.parse(readFileSync(configPath, 'utf8')).smtp; } catch (_) {}
}

// ── Database ─────────────────────────────────────────────────────────────────
const db = new DatabaseSync(path.join(__dirname, 'rasell.db'));

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    phone_last4 TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    consent_at TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS removal_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    broker_id INTEGER NOT NULL,
    broker_name TEXT NOT NULL,
    status TEXT DEFAULT 'pending',
    email_template TEXT,
    sent_at TEXT,
    response_notes TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id)
  );
`);

// ── Brokers ──────────────────────────────────────────────────────────────────
const brokersPath = path.join(__dirname, 'data', 'brokers.json');
const brokers = JSON.parse(readFileSync(brokersPath, 'utf8'));

// ── Helpers ──────────────────────────────────────────────────────────────────
function sha256(str) {
  return createHash('sha256').update(str).digest('hex');
}

function calcRiskScore(input, type) {
  const hash = sha256(input.toLowerCase().trim());
  let score = 45;

  if (type === 'phone') {
    const digits = input.replace(/\D/g, '');
    const prefix3 = digits.slice(0, 3);
    const thaiMobilePrefixes = ['060','061','062','063','064','065','066',
      '080','081','082','083','084','085','086','087','088','089',
      '090','091','092','093','094','095','096','097','098','099'];
    if (thaiMobilePrefixes.includes(prefix3)) score += 25;
  }

  if (type === 'email') {
    const domain = input.split('@')[1] || '';
    const commonDomains = ['gmail.com','yahoo.com','hotmail.com','outlook.com',
      'live.com','icloud.com','me.com','msn.com','mail.com','protonmail.com'];
    if (commonDomains.includes(domain.toLowerCase())) score += 10;
  }

  // Deterministic variation from hash
  const variation = (parseInt(hash.slice(0, 8), 16) % 30) - 10;
  score += variation;

  return Math.max(30, Math.min(98, score));
}

function matchBrokers(input, type, riskScore) {
  const hash = sha256(input.toLowerCase().trim());
  // Filter brokers that can check this type
  const eligible = brokers.filter(b => b.checkTypes.includes(type) || b.checkTypes.includes('both'));

  // Sort deterministically by hash XOR broker id
  const sorted = [...eligible].sort((a, b) => {
    const ha = parseInt(sha256(hash + a.id).slice(0, 8), 16);
    const hb = parseInt(sha256(hash + b.id).slice(0, 8), 16);
    return ha - hb;
  });

  const matchCount = Math.round((riskScore / 100) * 0.8 * eligible.length);
  const found = sorted.slice(0, Math.max(1, matchCount));
  const foundIds = new Set(found.map(b => b.id));
  const notFound = eligible.filter(b => !foundIds.has(b.id));

  return { found, notFound };
}

function buildEmailTemplate(broker, userName, userEmail, userPhone) {
  const dateStr = new Date().toLocaleDateString('en-GB', { day: '2-digit', month: 'long', year: 'numeric' });
  return `Subject: Personal Data Erasure Request – PDPA B.E. 2562 Section 33

To: ${broker.removalEmail}
Date: ${dateStr}

Dear Data Protection Officer / Privacy Team at ${broker.name},

I am writing to formally request the erasure and removal of all personal data you hold relating to me, pursuant to the Personal Data Protection Act B.E. 2562 (PDPA), specifically Section 33 (Right to Erasure).

My details:
  Full Name : ${userName}
  Email     : ${userEmail}
  Phone     : ${userPhone || 'N/A'}

ถึงเจ้าหน้าที่คุ้มครองข้อมูล / ทีมความเป็นส่วนตัวของ ${broker.nameTh},

ข้าพเจ้าขอส่งคำขอนี้เพื่อขอให้ลบและยกเลิกข้อมูลส่วนบุคคลทั้งหมดของข้าพเจ้าที่ท่านเก็บไว้ ตามพระราชบัญญัติคุ้มครองข้อมูลส่วนบุคคล พ.ศ. 2562 (PDPA) มาตรา 33 (สิทธิในการลบข้อมูล)

────────────────────────────────────────

Under Section 33 of the PDPA, I request that you:
1. Permanently erase all personal data associated with the above contact details from your systems and databases.
2. Confirm in writing that the data has been erased within 30 days of this request.
3. Notify any third parties to whom you have disclosed my personal data of this erasure request.
4. Cease any further processing, selling, or sharing of my personal data.

ภายใต้มาตรา 33 แห่ง PDPA ข้าพเจ้าขอให้ท่าน:
1. ลบข้อมูลส่วนบุคคลที่เกี่ยวข้องกับข้อมูลการติดต่อข้างต้นออกจากระบบและฐานข้อมูลของท่านอย่างถาวร
2. ยืนยันเป็นลายลักษณ์อักษรว่าข้อมูลได้ถูกลบแล้วภายใน 30 วันนับจากคำขอนี้
3. แจ้งบุคคลที่สามที่ท่านเปิดเผยข้อมูลส่วนตัวของข้าพเจ้าเกี่ยวกับคำขอลบข้อมูลนี้
4. หยุดการประมวลผล การขาย หรือการแบ่งปันข้อมูลส่วนตัวของข้าพเจ้าต่อไป

────────────────────────────────────────

This request is made under Thai law. Failure to comply within the statutory timeframe may result in a formal complaint to the Personal Data Protection Committee (PDPC).

คำขอนี้จัดทำขึ้นภายใต้กฎหมายไทย การไม่ปฏิบัติตามภายในระยะเวลาที่กฎหมายกำหนดอาจส่งผลให้มีการร้องเรียนอย่างเป็นทางการต่อคณะกรรมการคุ้มครองข้อมูลส่วนบุคคล (PDPC)

Sincerely,
${userName}
${userEmail}
${userPhone || ''}

---
This request was generated via RASELL – Thailand Privacy Protection Platform
PDPA B.E. 2562 | pdpc.or.th
`;
}

// ── Mailer ───────────────────────────────────────────────────────────────────
let transporter = null;

async function getTransporter() {
  if (transporter) return transporter;
  if (smtpConfig) {
    transporter = nodemailer.createTransport(smtpConfig);
  } else {
    const testAccount = await nodemailer.createTestAccount();
    transporter = nodemailer.createTransport({
      host: 'smtp.ethereal.email',
      port: 587,
      secure: false,
      auth: { user: testAccount.user, pass: testAccount.pass },
    });
    console.log('[RASELL] Using Ethereal test email:', testAccount.user);
  }
  return transporter;
}

// ── Auth Middleware ───────────────────────────────────────────────────────────
function authMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (_) {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

// ── App ───────────────────────────────────────────────────────────────────────
const app = express();
app.use(cors());
app.use(express.json());

// POST /api/auth/register
app.post('/api/auth/register', async (req, res) => {
  try {
    const { email, password, fullName } = req.body;
    if (!email || !password || !fullName)
      return res.status(400).json({ error: 'Missing required fields' });
    if (password.length < 8)
      return res.status(400).json({ error: 'Password must be at least 8 characters' });

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email.toLowerCase());
    if (existing) return res.status(409).json({ error: 'Email already registered' });

    const hash = await bcrypt.hash(password, 10);
    const stmt = db.prepare(
      "INSERT INTO users (email, password_hash, full_name, consent_at) VALUES (?, ?, ?, datetime('now'))"
    );
    const result = stmt.run(email.toLowerCase(), hash, fullName);
    const userId = result.lastInsertRowid;
    const token = jwt.sign({ id: userId, email: email.toLowerCase() }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user: { id: userId, email: email.toLowerCase(), fullName } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Registration failed' });
  }
});

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password)
      return res.status(400).json({ error: 'Missing email or password' });

    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email.toLowerCase());
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });

    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) return res.status(401).json({ error: 'Invalid credentials' });

    const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user: { id: user.id, email: user.email, fullName: user.full_name } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Login failed' });
  }
});

// GET /api/auth/me
app.get('/api/auth/me', authMiddleware, (req, res) => {
  const user = db.prepare('SELECT id, email, full_name, created_at FROM users WHERE id = ?').get(req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  res.json({ id: user.id, email: user.email, fullName: user.full_name, createdAt: user.created_at });
});

// GET /api/brokers
app.get('/api/brokers', (_req, res) => {
  res.json(brokers);
});

// POST /api/check
app.post('/api/check', authMiddleware, (req, res) => {
  try {
    const { input, type } = req.body;
    if (!input || !type) return res.status(400).json({ error: 'Missing input or type' });
    if (!['email', 'phone'].includes(type)) return res.status(400).json({ error: 'Type must be email or phone' });

    const riskScore = calcRiskScore(input, type);
    const { found, notFound } = matchBrokers(input, type, riskScore);

    res.json({ riskScore, found, notFound });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Check failed' });
  }
});

// GET /api/requests
app.get('/api/requests', authMiddleware, (req, res) => {
  const requests = db.prepare(
    'SELECT * FROM removal_requests WHERE user_id = ? ORDER BY created_at DESC'
  ).all(req.user.id);
  res.json(requests);
});

// POST /api/requests/create
app.post('/api/requests/create', authMiddleware, (req, res) => {
  try {
    const { brokerIds, userName, userEmail, userPhone } = req.body;
    if (!brokerIds || !Array.isArray(brokerIds) || brokerIds.length === 0)
      return res.status(400).json({ error: 'brokerIds array required' });

    const created = [];
    for (const brokerId of brokerIds) {
      const broker = brokers.find(b => b.id === brokerId);
      if (!broker) continue;

      // Skip if already exists for this user
      const existing = db.prepare(
        'SELECT id FROM removal_requests WHERE user_id = ? AND broker_id = ?'
      ).get(req.user.id, brokerId);
      if (existing) continue;

      const template = buildEmailTemplate(broker, userName, userEmail, userPhone);
      const stmt = db.prepare(
        "INSERT INTO removal_requests (user_id, broker_id, broker_name, status, email_template) VALUES (?, ?, ?, 'pending', ?)"
      );
      const result = stmt.run(req.user.id, brokerId, broker.name, template);
      created.push({ id: result.lastInsertRowid, brokerId, brokerName: broker.name, status: 'pending' });
    }

    res.json({ created, count: created.length });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Failed to create requests' });
  }
});

// POST /api/requests/:id/send
app.post('/api/requests/:id/send', authMiddleware, async (req, res) => {
  try {
    const request = db.prepare(
      'SELECT * FROM removal_requests WHERE id = ? AND user_id = ?'
    ).get(req.params.id, req.user.id);
    if (!request) return res.status(404).json({ error: 'Request not found' });

    const broker = brokers.find(b => b.id === request.broker_id);
    if (!broker) return res.status(404).json({ error: 'Broker not found' });

    const transport = await getTransporter();
    const lines = request.email_template.split('\n');
    const subjectLine = lines[0].replace('Subject: ', '');

    const info = await transport.sendMail({
      from: '"RASELL Privacy" <privacy@rasell.th>',
      to: broker.removalEmail,
      subject: subjectLine,
      text: lines.slice(2).join('\n'),
    });

    const previewUrl = nodemailer.getTestMessageUrl(info);
    if (previewUrl) console.log('[RASELL] Preview email:', previewUrl);

    db.prepare(
      "UPDATE removal_requests SET status = 'sent', sent_at = datetime('now') WHERE id = ?"
    ).run(request.id);

    res.json({ success: true, messageId: info.messageId, previewUrl: previewUrl || null });
  } catch (err) {
    console.error(err);
    db.prepare("UPDATE removal_requests SET status = 'failed' WHERE id = ?").run(req.params.id);
    res.status(500).json({ error: 'Failed to send email' });
  }
});

// POST /api/requests/send-all
app.post('/api/requests/send-all', authMiddleware, async (req, res) => {
  try {
    const pending = db.prepare(
      "SELECT * FROM removal_requests WHERE user_id = ? AND status = 'pending'"
    ).all(req.user.id);

    if (pending.length === 0) return res.json({ sent: 0, failed: 0 });

    const transport = await getTransporter();
    let sent = 0, failed = 0;
    const results = [];

    for (const request of pending) {
      try {
        const broker = brokers.find(b => b.id === request.broker_id);
        if (!broker) { failed++; continue; }

        const lines = request.email_template.split('\n');
        const subjectLine = lines[0].replace('Subject: ', '');

        const info = await transport.sendMail({
          from: '"RASELL Privacy" <privacy@rasell.th>',
          to: broker.removalEmail,
          subject: subjectLine,
          text: lines.slice(2).join('\n'),
        });

        const previewUrl = nodemailer.getTestMessageUrl(info);
        if (previewUrl) console.log('[RASELL] Preview:', previewUrl);

        db.prepare(
          "UPDATE removal_requests SET status = 'sent', sent_at = datetime('now') WHERE id = ?"
        ).run(request.id);

        sent++;
        results.push({ id: request.id, brokerName: request.broker_name, success: true, previewUrl });
      } catch (e) {
        db.prepare("UPDATE removal_requests SET status = 'failed' WHERE id = ?").run(request.id);
        failed++;
        results.push({ id: request.id, brokerName: request.broker_name, success: false });
      }
    }

    res.json({ sent, failed, results });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Send-all failed' });
  }
});

// PATCH /api/requests/:id/status
app.patch('/api/requests/:id/status', authMiddleware, (req, res) => {
  const { status } = req.body;
  const validStatuses = ['pending', 'sent', 'acknowledged', 'completed', 'failed'];
  if (!validStatuses.includes(status))
    return res.status(400).json({ error: 'Invalid status' });

  const request = db.prepare(
    'SELECT id FROM removal_requests WHERE id = ? AND user_id = ?'
  ).get(req.params.id, req.user.id);
  if (!request) return res.status(404).json({ error: 'Request not found' });

  db.prepare('UPDATE removal_requests SET status = ? WHERE id = ?').run(status, req.params.id);
  res.json({ success: true, id: req.params.id, status });
});

// DELETE /api/account - PDPA erasure
app.delete('/api/account', authMiddleware, (req, res) => {
  db.prepare('DELETE FROM removal_requests WHERE user_id = ?').run(req.user.id);
  db.prepare('DELETE FROM users WHERE id = ?').run(req.user.id);
  res.json({ success: true, message: 'Account and all associated data permanently deleted under PDPA B.E. 2562 Section 33.' });
});

// ── Start ─────────────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`[RASELL] API running at http://localhost:${PORT}`);
});
