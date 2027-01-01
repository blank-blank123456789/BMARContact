require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const path = require('path');

const app = express();
app.use(express.json({ limit: '8mb' })); // Allows compressed optional photo cards
app.use(express.static(path.join(__dirname, 'public')));

const ADMIN_USER = process.env.ADMIN_USER || 'AdminBMAR';
const ADMIN_PASS = process.env.ADMIN_PASS || 'SixthBatch';
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-in-render';

// Pre-hash admin password in memory for timing-safe comparison
const SALT = crypto.randomBytes(16).toString('hex');
const ADMIN_PASS_HASH = crypto.scryptSync(ADMIN_PASS, SALT, 64);

function verifyPassword(input) {
  const hash = crypto.scryptSync(String(input || ''), SALT, 64);
  return crypto.timingSafeEqual(hash, ADMIN_PASS_HASH);
}

// Lightweight in-memory login rate limiter (10 attempts / 15 min per IP)
const loginAttempts = new Map();
function loginRateLimit(req, res, next) {
  const ip = req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const windowMs = 15 * 60 * 1000;
  const entry = loginAttempts.get(ip) || { count: 0, resetAt: now + windowMs };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + windowMs;
  }
  entry.count += 1;
  loginAttempts.set(ip, entry);
  if (entry.count > 10) {
    return res.status(429).json({ error: 'Too many login attempts. Try again in 15 minutes.' });
  }
  next();
}

const SEED_CONTACTS = [
  { name: 'Cadet Arif Mahmud', wing: 'Deck', rank: 'Senior Cadet', cadetNo: 'BMAR-06-001', phone: '+8801711000001', whatsapp: '+8801711000001', email: 'arif.bmar6@example.com', vesselOrCompany: 'Seeking Sea-Phase', portCity: 'Rangpur', notes: 'BMAR 6th Batch', isEmergency: false, photoData: '' },
  { name: 'Cadet Nabila Rahman', wing: 'Engine', rank: 'Senior Cadet', cadetNo: 'BMAR-06-002', phone: '+8801711000002', whatsapp: '+8801711000002', email: 'nabila.bmar6@example.com', vesselOrCompany: 'K Line (Target)', portCity: 'Dhaka', notes: 'BMAR 6th Batch', isEmergency: false, photoData: '' },
  { name: 'Capt. Tariqul Islam', wing: 'Faculty', rank: 'Instructor', cadetNo: 'FAC-104', phone: '+8801711000003', whatsapp: '+8801711000003', email: 'tariq.bmar@example.com', vesselOrCompany: 'Bangladesh Marine Academy', portCity: 'Rangpur', notes: 'Navigation Wing', isEmergency: true, photoData: '' },
  { name: 'Adjutant Office Desk', wing: 'Admin', rank: 'Administration', cadetNo: 'ADMIN-01', phone: '+8801711000004', whatsapp: '', email: 'adjutant.bmar@example.com', vesselOrCompany: 'BMAR Rangpur', portCity: 'Rangpur', notes: 'Official Routing Desk', isEmergency: true, photoData: '' },
  { name: 'Cadet Tanvir Hasan', wing: 'Deck', rank: 'Cadet Captain', cadetNo: 'BMAR-06-005', phone: '+8801711000005', whatsapp: '+8801711000005', email: 'tanvir.bmar6@example.com', vesselOrCompany: 'Evergreen (Target)', portCity: 'Chattogram', notes: 'Batch Coordinator', isEmergency: true, photoData: '' },
  { name: 'Cadet Sumaiya Akter', wing: 'Medical', rank: 'First Aid Lead', cadetNo: 'BMAR-06-006', phone: '+8801711000006', whatsapp: '+8801711000006', email: 'sumaiya.bmar6@example.com', vesselOrCompany: 'Sickbay Liaison', portCity: 'Rangpur', notes: 'Campus Medical Support', isEmergency: true, photoData: '' }
];

const contactSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true },
    wing: { type: String, default: 'Deck', trim: true },
    rank: { type: String, default: '', trim: true },
    cadetNo: { type: String, default: '', trim: true },
    phone: { type: String, default: '', trim: true },
    whatsapp: { type: String, default: '', trim: true },
    email: { type: String, default: '', trim: true },
    vesselOrCompany: { type: String, default: '', trim: true },
    portCity: { type: String, default: '', trim: true },
    notes: { type: String, default: '', trim: true },
    isEmergency: { type: Boolean, default: false },
    photoData: { type: String, default: '' } // Optional URL or compressed data URL
  },
  { timestamps: true }
);

const auditLogSchema = new mongoose.Schema(
  {
    action: { type: String, required: true }, // CREATE, UPDATE, DELETE, IMPORT
    actor: { type: String, default: 'AdminBMAR' },
    summary: { type: String, required: true }
  },
  { timestamps: true }
);

const Contact = mongoose.model('Contact', contactSchema);
const AuditLog = mongoose.model('AuditLog', auditLogSchema);

function serializeContact(doc) {
  return {
    id: String(doc._id),
    name: doc.name,
    wing: doc.wing || doc.category || 'General',
    rank: doc.rank || doc.role || '',
    cadetNo: doc.cadetNo || '',
    phone: doc.phone || '',
    whatsapp: doc.whatsapp || '',
    email: doc.email || '',
    vesselOrCompany: doc.vesselOrCompany || '',
    portCity: doc.portCity || '',
    notes: doc.notes || '',
    isEmergency: Boolean(doc.isEmergency),
    photoData: doc.photoData || '',
    updatedAt: doc.updatedAt
  };
}

function sanitizePayload(body = {}) {
  return {
    name: String(body.name || '').trim(),
    wing: String(body.wing || body.category || 'General').trim(),
    rank: String(body.rank || body.role || '').trim(),
    cadetNo: String(body.cadetNo || '').trim(),
    phone: String(body.phone || '').trim(),
    whatsapp: String(body.whatsapp || '').trim(),
    email: String(body.email || '').trim(),
    vesselOrCompany: String(body.vesselOrCompany || '').trim(),
    portCity: String(body.portCity || '').trim(),
    notes: String(body.notes || '').trim(),
    isEmergency: Boolean(body.isEmergency),
    photoData: String(body.photoData || '').trim().slice(0, 450000) // Guard max ~450KB per photo
  };
}

function requireAdmin(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.admin = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Session expired. Please log in again.' });
  }
}

async function logAudit(action, actor, summary) {
  try {
    await AuditLog.create({ action, actor: actor || ADMIN_USER, summary });
  } catch {
    // Non-fatal
  }
}

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, dbConnected: mongoose.connection.readyState === 1 });
});

app.post('/api/login', loginRateLimit, (req, res) => {
  const { username, password } = req.body || {};
  if (username === ADMIN_USER && verifyPassword(password)) {
    const token = jwt.sign({ role: 'admin', username }, JWT_SECRET, { expiresIn: '24h' });
    return res.json({ token, username });
  }
  res.status(401).json({ error: 'Invalid username or password' });
});

app.get('/api/contacts', async (_req, res) => {
  const count = await Contact.countDocuments();
  if (count === 0) {
    await Contact.insertMany(SEED_CONTACTS);
  }
  const rows = await Contact.find().sort({ isEmergency: -1, name: 1 }).lean();
  res.json(rows.map(serializeContact));
});

app.post('/api/contacts', requireAdmin, async (req, res) => {
  const data = sanitizePayload(req.body);
  if (!data.name) return res.status(400).json({ error: 'Name is required' });
  const doc = await Contact.create(data);
  await logAudit('CREATE', req.admin.username, `Added ${data.name} (${data.wing})`);
  res.status(201).json(serializeContact(doc));
});

app.put('/api/contacts/:id', requireAdmin, async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: 'Invalid ID' });
  const data = sanitizePayload(req.body);
  if (!data.name) return res.status(400).json({ error: 'Name is required' });
  const doc = await Contact.findByIdAndUpdate(req.params.id, data, { new: true, runValidators: true }).lean();
  if (!doc) return res.status(404).json({ error: 'Contact not found' });
  await logAudit('UPDATE', req.admin.username, `Updated ${data.name}`);
  res.json(serializeContact(doc));
});

app.delete('/api/contacts/:id', requireAdmin, async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: 'Invalid ID' });
  const removed = await Contact.findByIdAndDelete(req.params.id).lean();
  if (removed) await logAudit('DELETE', req.admin.username, `Deleted ${removed.name}`);
  res.json({ ok: true });
});

app.post('/api/contacts/import', requireAdmin, async (req, res) => {
  const { mode = 'merge', skipDuplicates = true, contacts = [] } = req.body || {};
  if (!Array.isArray(contacts)) return res.status(400).json({ error: 'Invalid contacts list' });

  let cleaned = contacts.map(sanitizePayload).filter((c) => c.name);
  let skipped = 0;

  if (mode === 'replace') {
    await Contact.deleteMany({});
  } else if (skipDuplicates && cleaned.length > 0) {
    const existing = await Contact.find({}, 'phone email').lean();
    const phones = new Set(existing.map((e) => (e.phone || '').replace(/\D/g, '')).filter(Boolean));
    const emails = new Set(existing.map((e) => (e.email || '').toLowerCase()).filter(Boolean));

    const unique = [];
    for (const c of cleaned) {
      const p = c.phone.replace(/\D/g, '');
      const em = c.email.toLowerCase();
      if ((p && phones.has(p)) || (em && emails.has(em))) {
        skipped += 1;
      } else {
        if (p) phones.add(p);
        if (em) emails.add(em);
        unique.push(c);
      }
    }
    cleaned = unique;
  }

  if (cleaned.length > 0) {
    await Contact.insertMany(cleaned);
  }
  await logAudit('IMPORT', req.admin.username, `Imported ${cleaned.length} (${mode}, skipped ${skipped})`);
  res.json({ imported: cleaned.length, skipped, mode });
});

app.get('/api/audit-logs', requireAdmin, async (_req, res) => {
  const logs = await AuditLog.find().sort({ createdAt: -1 }).limit(100).lean();
  res.json(logs);
});

app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

async function start() {
  if (!process.env.MONGODB_URI) {
    console.error('Missing MONGODB_URI environment variable.');
    process.exit(1);
  }
  await mongoose.connect(process.env.MONGODB_URI);
  const port = process.env.PORT || 3000;
  app.listen(port, () => console.log(`BMAR Directory v2 running on port ${port}`));
}

start().catch((err) => {
  console.error('Startup failed:', err.message);
  process.exit(1);
});
