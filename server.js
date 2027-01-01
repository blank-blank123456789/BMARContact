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
const MAX_FEATURED = 20;
const MAX_PHONES = 10;

// Timing-safe password check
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

// Simple in-memory rate limiters
function getClientIp(req) {
  return (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.ip || 'unknown';
}

function makeLimiter(maxAttempts, windowMs, message) {
  const buckets = new Map();
  return {
    check(req, res, next) {
      const ip = getClientIp(req);
      const now = Date.now();
      let entry = buckets.get(ip);
      if (!entry || now > entry.resetAt) {
        entry = { count: 0, resetAt: now + windowMs };
      }
      if (entry.count >= maxAttempts) {
        return res.status(429).json({ error: message });
      }
      req._rateCtx = { ip, entry, buckets };
      next();
    },
    hit(req) {
      if (!req._rateCtx) return;
      req._rateCtx.entry.count += 1;
      req._rateCtx.buckets.set(req._rateCtx.ip, req._rateCtx.entry);
    },
    reset(req) {
      if (!req._rateCtx) return;
      req._rateCtx.buckets.delete(req._rateCtx.ip);
    }
  };
}

const loginLimiter = makeLimiter(10, 15 * 60 * 1000, 'Too many attempts. Please wait 15 minutes and try again.');
const submitLimiter = makeLimiter(15, 15 * 60 * 1000, 'Too many submissions right now. Please wait a few minutes and try again.');

const SEED_CONTACTS = [
  {
    name: 'Captain Md Shahed Sattar',
    wing: 'Command',
    rank: 'Commandant',
    cadetNo: '',
    phones: [{ label: 'Mobile', number: '+8801324764800', hasWhatsApp: true }],
    phone: '+8801324764800',
    whatsapp: '+8801324764800',
    email: 'commandant@macademyrangpur.gov.bd',
    vesselOrCompany: 'Bangladesh Marine Academy, Rangpur',
    portCity: 'Pirganj, Rangpur',
    notes: '',
    isEmergency: true,
    isFeatured: true,
    photoData: ''
  },
  {
    name: 'Cadet Arif Mahmud',
    wing: 'Deck',
    rank: 'Senior Cadet',
    cadetNo: 'BMAR-06-001',
    phones: [{ label: 'Mobile', number: '+8801711000001', hasWhatsApp: true }],
    phone: '+8801711000001',
    whatsapp: '+8801711000001',
    email: 'arif.bmar6@example.com',
    vesselOrCompany: 'Seeking Sea-Phase',
    portCity: 'Rangpur',
    notes: 'BMAR 6th Batch',
    isEmergency: false,
    isFeatured: true,
    photoData: ''
  },
  {
    name: 'Cadet Nabila Rahman',
    wing: 'Engine',
    rank: 'Senior Cadet',
    cadetNo: 'BMAR-06-002',
    phones: [{ label: 'Mobile', number: '+8801711000002', hasWhatsApp: true }],
    phone: '+8801711000002',
    whatsapp: '+8801711000002',
    email: 'nabila.bmar6@example.com',
    vesselOrCompany: 'Bangladesh Marine Academy, Rangpur',
    portCity: 'Dhaka',
    notes: 'BMAR 6th Batch',
    isEmergency: false,
    isFeatured: true,
    photoData: ''
  },
  {
    name: 'Cadet Tanvir Hasan',
    wing: 'Deck',
    rank: 'Cadet Captain',
    cadetNo: 'BMAR-06-005',
    phones: [{ label: 'Mobile', number: '+8801711000005', hasWhatsApp: true }],
    phone: '+8801711000005',
    whatsapp: '+8801711000005',
    email: 'tanvir.bmar6@example.com',
    vesselOrCompany: 'Batch Coordinator',
    portCity: 'Chattogram',
    notes: '',
    isEmergency: true,
    isFeatured: true,
    photoData: ''
  },
  {
    name: 'Cadet Sumaiya Akter',
    wing: 'Medical',
    rank: 'First Aid Lead',
    cadetNo: 'BMAR-06-006',
    phones: [{ label: 'Mobile', number: '+8801711000006', hasWhatsApp: true }],
    phone: '+8801711000006',
    whatsapp: '+8801711000006',
    email: 'sumaiya.bmar6@example.com',
    vesselOrCompany: 'Sickbay Liaison',
    portCity: 'Rangpur',
    notes: '',
    isEmergency: true,
    isFeatured: true,
    photoData: ''
  },
  {
    name: 'Adjutant Office Desk',
    wing: 'Admin',
    rank: 'Administration',
    cadetNo: 'ADMIN-01',
    phones: [{ label: 'Office', number: '+8801711000004', hasWhatsApp: false }],
    phone: '+8801711000004',
    whatsapp: '',
    email: 'adjutant.bmar@example.com',
    vesselOrCompany: 'BMAR Rangpur',
    portCity: 'Rangpur',
    notes: 'Official Routing Desk',
    isEmergency: true,
    isFeatured: false,
    photoData: ''
  }
];

const phoneEntrySchema = new mongoose.Schema(
  {
    label: { type: String, default: 'Mobile', trim: true },
    number: { type: String, required: true, trim: true },
    hasWhatsApp: { type: Boolean, default: false }
  },
  { _id: false }
);

const contactSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true },
    wing: { type: String, default: '', trim: true },
    rank: { type: String, default: '', trim: true },
    cadetNo: { type: String, default: '', trim: true },
    phones: { type: [phoneEntrySchema], default: [] },
    phone: { type: String, default: '', trim: true },
    whatsapp: { type: String, default: '', trim: true },
    email: { type: String, default: '', trim: true },
    vesselOrCompany: { type: String, default: '', trim: true },
    portCity: { type: String, default: '', trim: true },
    notes: { type: String, default: '', trim: true },
    isEmergency: { type: Boolean, default: false },
    isFeatured: { type: Boolean, default: false },
    photoData: { type: String, default: '' }
  },
  { timestamps: true }
);

const changeRequestSchema = new mongoose.Schema(
  {
    type: { type: String, enum: ['add', 'edit'], required: true },
    status: { type: String, enum: ['pending', 'approved', 'rejected'], default: 'pending' },
    targetId: { type: mongoose.Schema.Types.ObjectId, ref: 'Contact', default: null },
    proposed: {
      name: { type: String, required: true, trim: true },
      rank: { type: String, default: '', trim: true },
      cadetNo: { type: String, default: '', trim: true },
      phones: { type: [phoneEntrySchema], default: [] },
      phone: { type: String, default: '', trim: true },
      whatsapp: { type: String, default: '', trim: true },
      email: { type: String, default: '', trim: true },
      vesselOrCompany: { type: String, default: '', trim: true },
      portCity: { type: String, default: '', trim: true },
      notes: { type: String, default: '', trim: true },
      photoData: { type: String, default: '' }
    },
    submittedBy: { type: String, default: '', trim: true },
    submitterNote: { type: String, default: '', trim: true },
    reviewedBy: { type: String, default: '', trim: true },
    reviewedAt: { type: Date, default: null }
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
const ChangeRequest = mongoose.model('ChangeRequest', changeRequestSchema);
const AuditLog = mongoose.model('AuditLog', auditLogSchema);

const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

const onlyDigits = (s) => String(s || '').replace(/\D/g, '');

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

function parseBool(v) {
  return v === true || String(v || '').trim().toLowerCase() === 'true';
}

function normalizePhones(body = {}) {
  const list = [];
  const seen = new Set();

  const pushEntry = (label, number, hasWhatsApp) => {
    const num = String(number || '').trim().slice(0, 40);
    if (!num) return;
    const digits = onlyDigits(num);
    if (!digits) return;
    if (seen.has(digits)) {
      const existing = list.find((p) => onlyDigits(p.number) === digits);
      if (existing && hasWhatsApp) existing.hasWhatsApp = true;
      return;
    }
    if (list.length >= MAX_PHONES) return;
    seen.add(digits);
    const lbl = String(label || 'Mobile').trim().slice(0, 30) || 'Mobile';
    list.push({ label: lbl, number: num, hasWhatsApp: Boolean(hasWhatsApp) });
  };

  if (Array.isArray(body.phones) && body.phones.length > 0) {
    for (const p of body.phones) {
      if (!p) continue;
      if (typeof p === 'string') {
        pushEntry('Mobile', p, false);
      } else {
        pushEntry(p.label, p.number, parseBool(p.hasWhatsApp));
      }
    }
  } else {
    const rawPhone = String(body.phone || '').trim();
    const rawWa = String(body.whatsapp || '').trim();
    const waDigits = onlyDigits(rawWa);

    if (rawPhone) {
      const parts = rawPhone.split(/[;|]/).map((s) => s.trim()).filter(Boolean);
      parts.forEach((part, idx) => {
        const match = part.match(/^([A-Za-z][A-Za-z\s/]{0,20}):\s*(.+)$/);
        if (match) {
          const isWa = Boolean(waDigits && onlyDigits(match[2]) === waDigits) || /whatsapp/i.test(match[1]);
          pushEntry(match[1].trim(), match[2].trim(), isWa);
        } else {
          const isWa = Boolean(waDigits && onlyDigits(part) === waDigits);
          pushEntry(idx === 0 ? 'Mobile' : 'Other', part, isWa);
        }
      });
    }

    if (rawWa && !seen.has(waDigits)) {
      pushEntry('WhatsApp', rawWa, true);
    }

    // Optional CSV extras: extraPhones ("Office: +8802...; Home: +8801...") or phone2..phone5
    const extraRaw = String(body.extraPhones || '').trim();
    if (extraRaw) {
      extraRaw.split(/[;|]/).map((s) => s.trim()).filter(Boolean).forEach((part) => {
        const match = part.match(/^([A-Za-z][A-Za-z\s/]{0,20}):\s*(.+)$/);
        if (match) {
          pushEntry(match[1].trim(), match[2].trim(), /whatsapp/i.test(match[1]));
        } else {
          pushEntry('Other', part, false);
        }
      });
    }
    ['phone2', 'phone3', 'phone4', 'phone5'].forEach((k) => {
      if (body[k]) pushEntry('Other', body[k], false);
    });
  }

  return list;
}

function mirrorPhoneFields(phones) {
  const primary = phones[0]?.number || '';
  const waEntry = phones.find((p) => p.hasWhatsApp);
  return {
    phones,
    phone: primary,
    whatsapp: waEntry ? waEntry.number : ''
  };
}

function serializeContact(doc) {
  const phones = normalizePhones(doc);
  const mirrored = mirrorPhoneFields(phones);
  return {
    id: String(doc._id),
    name: doc.name || '',
    wing: doc.wing || doc.category || '',
    rank: doc.rank || doc.role || '',
    cadetNo: doc.cadetNo || '',
    phones: mirrored.phones,
    phone: mirrored.phone,
    whatsapp: mirrored.whatsapp,
    email: doc.email || '',
    vesselOrCompany: doc.vesselOrCompany || '',
    portCity: doc.portCity || '',
    notes: doc.notes || '',
    isEmergency: Boolean(doc.isEmergency),
    isFeatured: Boolean(doc.isFeatured),
    photoData: sanitizePhoto(doc.photoData),
    updatedAt: doc.updatedAt
  };
}

function sanitizeContactPayload(body = {}, options = {}) {
  const { allowAdminFlags = true, preserveWing = null, keepWingIfProvided = true } = options;
  const phones = normalizePhones(body);
  const mirrored = mirrorPhoneFields(phones);
  const base = {
    name: String(body.name || '').trim().slice(0, 140),
    rank: String(body.rank || body.role || '').trim().slice(0, 80),
    cadetNo: String(body.cadetNo || '').trim().slice(0, 50),
    phones: mirrored.phones,
    phone: mirrored.phone,
    whatsapp: mirrored.whatsapp,
    email: String(body.email || '').trim().slice(0, 120),
    vesselOrCompany: String(body.vesselOrCompany || '').trim().slice(0, 120),
    portCity: String(body.portCity || '').trim().slice(0, 80),
    notes: String(body.notes || '').trim().slice(0, 600),
    photoData: sanitizePhoto(body.photoData)
  };

  if (preserveWing !== null) {
    base.wing = preserveWing;
  } else if (keepWingIfProvided && (body.wing !== undefined || body.category !== undefined)) {
    base.wing = String(body.wing || body.category || '').trim().slice(0, 60);
  }

  if (allowAdminFlags) {
    base.isEmergency = parseBool(body.isEmergency);
    base.isFeatured = parseBool(body.isFeatured);
  }
  return base;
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

function collectPhoneDigits(contact) {
  const set = new Set();
  normalizePhones(contact).forEach((p) => {
    const d = onlyDigits(p.number);
    if (d) set.add(d);
  });
  return set;
}

function serializeRequest(doc, targetMap) {
  const targetDoc = doc.targetId ? targetMap.get(String(doc.targetId)) || null : null;
  const phones = normalizePhones(doc.proposed || {});
  const mirrored = mirrorPhoneFields(phones);
  return {
    id: String(doc._id),
    type: doc.type,
    status: doc.status,
    targetId: doc.targetId ? String(doc.targetId) : null,
    targetMissing: doc.type === 'edit' && !targetDoc,
    current: targetDoc ? serializeContact(targetDoc) : null,
    proposed: {
      name: doc.proposed?.name || '',
      rank: doc.proposed?.rank || '',
      cadetNo: doc.proposed?.cadetNo || '',
      phones: mirrored.phones,
      phone: mirrored.phone,
      whatsapp: mirrored.whatsapp,
      email: doc.proposed?.email || '',
      vesselOrCompany: doc.proposed?.vesselOrCompany || '',
      portCity: doc.proposed?.portCity || '',
      notes: doc.proposed?.notes || '',
      photoData: sanitizePhoto(doc.proposed?.photoData)
    },
    submittedBy: doc.submittedBy || '',
    submitterNote: doc.submitterNote || '',
    createdAt: doc.createdAt
  };
}

// --- Health & Auth ---
app.get('/api/health', (_req, res) => {
  res.json({ ok: true, dbConnected: mongoose.connection.readyState === 1 });
});

app.post('/api/login', loginLimiter.check, (req, res) => {
  const { username, password } = req.body || {};
  if (String(username || '').trim() === ADMIN_USER && verifyPassword(password)) {
    loginLimiter.reset(req);
    const token = jwt.sign({ role: 'admin', username: ADMIN_USER }, JWT_SECRET, { expiresIn: '24h' });
    return res.json({ token, username: ADMIN_USER });
  }
  loginLimiter.hit(req);
  res.status(401).json({ error: 'Incorrect username or password.' });
});

// --- Contacts ---
app.get('/api/contacts', asyncHandler(async (_req, res) => {
  await ensureSeeded();
  const rows = await Contact.find().sort({ isEmergency: -1, name: 1 }).lean();
  res.json(rows.map(serializeContact));
}));

app.post('/api/contacts', requireAdmin, asyncHandler(async (req, res) => {
  const data = sanitizeContactPayload(req.body, { allowAdminFlags: true });
  if (!data.name) return res.status(400).json({ error: 'Name is required.' });
  if (data.isFeatured) {
    const featuredCount = await Contact.countDocuments({ isFeatured: true });
    if (featuredCount >= MAX_FEATURED) {
      return res.status(400).json({ error: `You can feature up to ${MAX_FEATURED} contacts at a time.` });
    }
  }
  const doc = await Contact.create(data);
  await logAudit('Added', req.admin.username, data.name);
  res.status(201).json(serializeContact(doc));
}));

app.put('/api/contacts/:id', requireAdmin, asyncHandler(async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: 'Invalid contact.' });
  const existing = await Contact.findById(req.params.id).lean();
  if (!existing) return res.status(404).json({ error: 'Contact not found.' });

  const data = sanitizeContactPayload(req.body, {
    allowAdminFlags: true,
    preserveWing: req.body.wing !== undefined ? String(req.body.wing || '').trim().slice(0, 60) : (existing.wing || '')
  });
  if (!data.name) return res.status(400).json({ error: 'Name is required.' });

  if (data.isFeatured && !existing.isFeatured) {
    const featuredCount = await Contact.countDocuments({ isFeatured: true });
    if (featuredCount >= MAX_FEATURED) {
      return res.status(400).json({ error: `You can feature up to ${MAX_FEATURED} contacts at a time.` });
    }
  }

  const doc = await Contact.findByIdAndUpdate(req.params.id, data, { new: true, runValidators: true }).lean();
  await logAudit('Updated', req.admin.username, data.name);
  res.json(serializeContact(doc));
}));

// Quick toggle single featured flag
app.patch('/api/contacts/:id/featured', requireAdmin, asyncHandler(async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: 'Invalid contact.' });
  const existing = await Contact.findById(req.params.id).lean();
  if (!existing) return res.status(404).json({ error: 'Contact not found.' });

  const nextVal = req.body.isFeatured !== undefined ? parseBool(req.body.isFeatured) : !existing.isFeatured;
  if (nextVal && !existing.isFeatured) {
    const count = await Contact.countDocuments({ isFeatured: true });
    if (count >= MAX_FEATURED) {
      return res.status(400).json({ error: `You can feature up to ${MAX_FEATURED} contacts. Unfeature one first.` });
    }
  }
  const doc = await Contact.findByIdAndUpdate(req.params.id, { isFeatured: nextVal }, { new: true }).lean();
  await logAudit(nextVal ? 'Featured' : 'Unfeatured', req.admin.username, doc.name);
  res.json(serializeContact(doc));
}));

// Bulk update featured contacts (Manage Featured checklist)
app.post('/api/contacts/featured', requireAdmin, asyncHandler(async (req, res) => {
  const { ids = [] } = req.body || {};
  if (!Array.isArray(ids)) return res.status(400).json({ error: 'Invalid selection.' });
  const validIds = [...new Set(ids.filter((id) => mongoose.isValidObjectId(id)))];
  if (validIds.length > MAX_FEATURED) {
    return res.status(400).json({ error: `Please select ${MAX_FEATURED} contacts or fewer.` });
  }
  await Contact.updateMany({}, { $set: { isFeatured: false } });
  if (validIds.length > 0) {
    await Contact.updateMany({ _id: { $in: validIds } }, { $set: { isFeatured: true } });
  }
  await logAudit('Featured', req.admin.username, `Updated featured list (${validIds.length})`);
  res.json({ ok: true, count: validIds.length });
}));

app.delete('/api/contacts/:id', requireAdmin, asyncHandler(async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: 'Invalid contact.' });
  const removed = await Contact.findByIdAndDelete(req.params.id).lean();
  if (removed) {
    await ChangeRequest.deleteMany({ targetId: removed._id, status: 'pending' });
    await logAudit('Deleted', req.admin.username, removed.name);
  }
  res.json({ ok: true });
}));

// --- Public User Submissions (Require Admin Approval) ---
app.post('/api/requests', submitLimiter.check, asyncHandler(async (req, res) => {
  const { type = 'add', targetId = null, proposed = {}, submittedBy = '', submitterNote = '' } = req.body || {};
  if (type !== 'add' && type !== 'edit') {
    return res.status(400).json({ error: 'Invalid request type.' });
  }

  let target = null;
  if (type === 'edit') {
    if (!targetId || !mongoose.isValidObjectId(targetId)) {
      return res.status(400).json({ error: 'Invalid contact selected.' });
    }
    target = await Contact.findById(targetId).lean();
    if (!target) return res.status(404).json({ error: 'Contact no longer exists.' });
  }

  const cleanProposed = sanitizeContactPayload(proposed, {
    allowAdminFlags: false,
    keepWingIfProvided: false
  });
  if (!cleanProposed.name) {
    return res.status(400).json({ error: 'Please enter a name.' });
  }

  submitLimiter.hit(req);
  await ChangeRequest.create({
    type,
    status: 'pending',
    targetId: target ? target._id : null,
    proposed: cleanProposed,
    submittedBy: String(submittedBy || '').trim().slice(0, 80),
    submitterNote: String(submitterNote || '').trim().slice(0, 300)
  });

  res.status(201).json({ ok: true, message: 'Sent for admin approval.' });
}));

// --- Admin Approval Queue ---
app.get('/api/requests/count', requireAdmin, asyncHandler(async (_req, res) => {
  const count = await ChangeRequest.countDocuments({ status: 'pending' });
  res.json({ count });
}));

app.get('/api/requests', requireAdmin, asyncHandler(async (_req, res) => {
  const pending = await ChangeRequest.find({ status: 'pending' }).sort({ createdAt: -1 }).limit(100).lean();
  const targetIds = pending.map((r) => r.targetId).filter(Boolean);
  const targets = targetIds.length ? await Contact.find({ _id: { $in: targetIds } }).lean() : [];
  const targetMap = new Map(targets.map((t) => [String(t._id), t]));
  res.json(pending.map((r) => serializeRequest(r, targetMap)));
}));

app.post('/api/requests/:id/approve', requireAdmin, asyncHandler(async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: 'Invalid request.' });
  const reqDoc = await ChangeRequest.findById(req.params.id);
  if (!reqDoc || reqDoc.status !== 'pending') {
    return res.status(404).json({ error: 'This request was already handled.' });
  }

  const sourcePayload = req.body && req.body.override ? req.body.override : reqDoc.proposed;

  if (reqDoc.type === 'add') {
    const data = sanitizeContactPayload(sourcePayload, {
      allowAdminFlags: Boolean(req.body && req.body.override),
      preserveWing: ''
    });
    if (!data.name) return res.status(400).json({ error: 'Name is required.' });
    if (data.isFeatured) {
      const count = await Contact.countDocuments({ isFeatured: true });
      if (count >= MAX_FEATURED) data.isFeatured = false;
    }
    const created = await Contact.create(data);
    reqDoc.status = 'approved';
    reqDoc.reviewedBy = req.admin.username;
    reqDoc.reviewedAt = new Date();
    await reqDoc.save();
    await logAudit('Approved', req.admin.username, `Added ${created.name}`);
    return res.json({ ok: true, contact: serializeContact(created) });
  }

  const target = reqDoc.targetId ? await Contact.findById(reqDoc.targetId).lean() : null;
  if (!target) {
    return res.status(409).json({ error: 'Original contact was deleted. Please reject this request or add it manually.' });
  }

  const hasOverride = Boolean(req.body && req.body.override);
  const data = sanitizeContactPayload(sourcePayload, {
    allowAdminFlags: hasOverride,
    preserveWing: target.wing || ''
  });
  if (!hasOverride) {
    data.isEmergency = Boolean(target.isEmergency);
    data.isFeatured = Boolean(target.isFeatured);
  } else if (data.isFeatured && !target.isFeatured) {
    const count = await Contact.countDocuments({ isFeatured: true });
    if (count >= MAX_FEATURED) data.isFeatured = false;
  }
  if (!data.name) return res.status(400).json({ error: 'Name is required.' });

  const updated = await Contact.findByIdAndUpdate(target._id, data, { new: true, runValidators: true }).lean();
  reqDoc.status = 'approved';
  reqDoc.reviewedBy = req.admin.username;
  reqDoc.reviewedAt = new Date();
  await reqDoc.save();
  await logAudit('Approved', req.admin.username, `Updated ${updated.name}`);
  res.json({ ok: true, contact: serializeContact(updated) });
}));

app.post('/api/requests/:id/reject', requireAdmin, asyncHandler(async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: 'Invalid request.' });
  const reqDoc = await ChangeRequest.findById(req.params.id);
  if (!reqDoc || reqDoc.status !== 'pending') {
    return res.status(404).json({ error: 'This request was already handled.' });
  }
  reqDoc.status = 'rejected';
  reqDoc.reviewedBy = req.admin.username;
  reqDoc.reviewedAt = new Date();
  await reqDoc.save();
  await logAudit('Rejected', req.admin.username, `${reqDoc.type === 'add' ? 'New contact' : 'Edit'} for ${reqDoc.proposed?.name || 'Unknown'}`);
  res.json({ ok: true });
}));

// --- Import ---
app.post('/api/contacts/import', requireAdmin, asyncHandler(async (req, res) => {
  const { mode = 'merge', skipDuplicates = true, contacts = [] } = req.body || {};
  if (!Array.isArray(contacts)) return res.status(400).json({ error: 'Could not read contact list.' });

  let cleaned = contacts
    .slice(0, 2000)
    .map((c) => sanitizeContactPayload(c, { allowAdminFlags: true }))
    .filter((c) => c.name);
  let skipped = 0;

  // Enforce max featured cap cleanly during import
  let featuredUsed = mode === 'replace' ? 0 : await Contact.countDocuments({ isFeatured: true });
  cleaned.forEach((c) => {
    if (c.isFeatured) {
      if (featuredUsed < MAX_FEATURED) featuredUsed += 1;
      else c.isFeatured = false;
    }
  });

  if (mode === 'replace') {
    await Contact.deleteMany({});
  } else if (skipDuplicates && cleaned.length > 0) {
    const existing = await Contact.find({}, 'phones phone whatsapp email').lean();
    const phones = new Set();
    const emails = new Set();
    existing.forEach((e) => {
      collectPhoneDigits(e).forEach((d) => phones.add(d));
      const em = (e.email || '').toLowerCase();
      if (em) emails.add(em);
    });

    const unique = [];
    for (const c of cleaned) {
      const cDigits = [...collectPhoneDigits(c)];
      const em = c.email.toLowerCase();
      const dupPhone = cDigits.some((d) => phones.has(d));
      const dupEmail = Boolean(em && emails.has(em));
      if (dupPhone || dupEmail) {
        skipped += 1;
      } else {
        cDigits.forEach((d) => phones.add(d));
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
