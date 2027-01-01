require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const path = require('path');

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '8mb' }));
app.use(express.static(path.join(__dirname, 'public')));

app.use('/api', (_req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});

const ADMIN_USER = (process.env.ADMIN_USER || 'AdminBMAR').trim();
const ADMIN_PASS = (process.env.ADMIN_PASS || 'SixthBatch').trim();
const JWT_SECRET = (process.env.JWT_SECRET || '').trim() || 'dev-secret-change-in-render';

// Pre-hash password in memory for timing-safe verification
const SALT = crypto.randomBytes(16).toString('hex');
const ADMIN_PASS_HASH = crypto.scryptSync(ADMIN_PASS, SALT, 64);

function verifyPassword(input) {
  try {
    const hash = crypto.scryptSync(String(input || ''), SALT, 64);
    return crypto.timingSafeEqual(hash, ADMIN_PASS_HASH);
  } catch {
    return false;
  }
}

// Rate limit repeated failed sign-in attempts (10 / 15 min per IP)
const loginAttempts = new Map();
function getClientIp(req) {
  return (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.ip || 'unknown';
}

function loginRateLimit(req, res, next) {
  const ip = getClientIp(req);
  const now = Date.now();
  const windowMs = 15 * 60 * 1000;
  const entry = loginAttempts.get(ip) || { count: 0, resetAt: now + windowMs };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + windowMs;
  }
  if (entry.count >= 10) {
    return res.status(429).json({ error: 'Too many attempts. Please wait 15 minutes and try again.' });
  }
  req._loginEntry = { ip, entry };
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
    photoData: { type: String, default: '' }
  },
  { timestamps: true }
);

const auditLogSchema = new mongoose.Schema(
  {
    action: { type: String, required: true },
    actor: { type: String, default: 'AdminBMAR' },
    summary: { type: String, required: true }
  },
  { timestamps: true }
);

const Contact = mongoose.model('Contact', contactSchema);
const AuditLog = mongoose.model('AuditLog', auditLogSchema);

const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

function sanitizePhoto(raw) {
  const val = String(raw || '').trim();
  if (!val || val.length > 450000) return '';
  if (/^data:image\/(jpeg|jpg|png|webp|gif);base64,/i.test(val)) return val;
  try {
    const parsed = new URL(val);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') return val;
  } catch {
    return '';
  }
  return '';
}

function serializeContact(doc) {
  return {
    id: String(doc._id),
    name: doc.name || '',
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
    photoData: sanitizePhoto(doc.photoData),
    updatedAt: doc.updatedAt
  };
}

function sanitizePayload(body = {}) {
  return {
    name: String(body.name || '').trim().slice(0, 140),
    wing: String(body.wing || body.category || 'General').trim().slice(0, 60),
    rank: String(body.rank || body.role || '').trim().slice(0, 80),
    cadetNo: String(body.cadetNo || '').trim().slice(0, 50),
    phone: String(body.phone || '').trim().slice(0, 40),
    whatsapp: String(body.whatsapp || '').trim().slice(0, 40),
    email: String(body.email || '').trim().slice(0, 120),
    vesselOrCompany: String(body.vesselOrCompany || '').trim().slice(0, 120),
    portCity: String(body.portCity || '').trim().slice(0, 80),
    notes: String(body.notes || '').trim().slice(0, 600),
    isEmergency: body.isEmergency === true || String(body.isEmergency).toLowerCase() === 'true',
    photoData: sanitizePhoto(body.photoData)
  };
}

function requireAdmin(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (!token) return res.status(401).json({ error: 'Please sign in again.' });
  try {
    req.admin = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Session expired. Please sign in again.' });
  }
}

async function logAudit(action, actor, summary) {
  try {
    await AuditLog.create({ action, actor: actor || ADMIN_USER, summary });
  } catch {
    // Non-fatal
  }
}

let seedPromise = null;
async function ensureSeeded() {
  const count = await Contact.countDocuments();
  if (count > 0) return;
  const logCount = await AuditLog.countDocuments();
  if (logCount > 0) return;
  if (!seedPromise) {
    seedPromise = Promise.all([Contact.countDocuments(), AuditLog.countDocuments()])
      .then(([c, l]) => (c === 0 && l === 0 ? Contact.insertMany(SEED_CONTACTS) : null))
      .finally(() => { seedPromise = null; });
  }
  await seedPromise;
}

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, dbConnected: mongoose.connection.readyState === 1 });
});

app.post('/api/login', loginRateLimit, (req, res) => {
  const { username, password } = req.body || {};
  const { ip, entry } = req._loginEntry;
  if (String(username || '').trim() === ADMIN_USER && verifyPassword(password)) {
    loginAttempts.delete(ip);
    const token = jwt.sign({ role: 'admin', username: ADMIN_USER }, JWT_SECRET, { expiresIn: '24h' });
    return res.json({ token, username: ADMIN_USER });
  }
  entry.count += 1;
  loginAttempts.set(ip, entry);
  res.status(401).json({ error: 'Incorrect username or password.' });
});

app.get('/api/contacts', asyncHandler(async (_req, res) => {
  await ensureSeeded();
  const rows = await Contact.find().sort({ isEmergency: -1, name: 1 }).lean();
  res.json(rows.map(serializeContact));
}));

app.post('/api/contacts', requireAdmin, asyncHandler(async (req, res) => {
  const data = sanitizePayload(req.body);
  if (!data.name) return res.status(400).json({ error: 'Name is required.' });
  const doc = await Contact.create(data);
  await logAudit('Added', req.admin.username, `${data.name} (${data.wing})`);
  res.status(201).json(serializeContact(doc));
}));

app.put('/api/contacts/:id', requireAdmin, asyncHandler(async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: 'Invalid contact.' });
  const data = sanitizePayload(req.body);
  if (!data.name) return res.status(400).json({ error: 'Name is required.' });
  const doc = await Contact.findByIdAndUpdate(req.params.id, data, { new: true, runValidators: true }).lean();
  if (!doc) return res.status(404).json({ error: 'Contact not found.' });
  await logAudit('Updated', req.admin.username, data.name);
  res.json(serializeContact(doc));
}));

app.delete('/api/contacts/:id', requireAdmin, asyncHandler(async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: 'Invalid contact.' });
  const removed = await Contact.findByIdAndDelete(req.params.id).lean();
  if (removed) await logAudit('Deleted', req.admin.username, removed.name);
  res.json({ ok: true });
}));

app.post('/api/contacts/import', requireAdmin, asyncHandler(async (req, res) => {
  const { mode = 'merge', skipDuplicates = true, contacts = [] } = req.body || {};
  if (!Array.isArray(contacts)) return res.status(400).json({ error: 'Could not read contact list.' });

  let cleaned = contacts.slice(0, 2000).map(sanitizePayload).filter((c) => c.name);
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
  const verb = mode === 'replace' ? 'Replaced directory with' : 'Added';
  await logAudit('Imported', req.admin.username, `${verb} ${cleaned.length} contacts${skipped ? ` (${skipped} skipped)` : ''}`);
  res.json({ imported: cleaned.length, skipped, mode });
}));

app.get('/api/audit-logs', requireAdmin, asyncHandler(async (_req, res) => {
  const logs = await AuditLog.find().sort({ createdAt: -1 }).limit(80).lean();
  res.json(logs);
}));

app.use('/api', (_req, res) => {
  res.status(404).json({ error: 'Not found' });
});

app.use((req, res) => {
  if (req.method === 'GET') {
    return res.sendFile(path.join(__dirname, 'public', 'index.html'));
  }
  res.status(404).end();
});

app.use((err, _req, res, _next) => {
  console.error('Request error:', err.message);
  if (err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'The uploaded file or photo is too large.' });
  }
  res.status(500).json({ error: 'Something went wrong. Please try again.' });
});

async function start() {
  if (!process.env.MONGODB_URI) {
    console.error('Missing MONGODB_URI environment variable.');
    process.exit(1);
  }
  await mongoose.connect(process.env.MONGODB_URI, { serverSelectionTimeoutMS: 12000 });
  const port = process.env.PORT || 3000;
  app.listen(port, () => console.log(`BMAR Directory listening on port ${port}`));
}

start().catch((err) => {
  console.error('Startup failed:', err.message);
  process.exit(1);
});
