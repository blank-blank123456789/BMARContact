require('dotenv').config();

const crypto = require('crypto');
const path = require('path');
const express = require('express');
const jwt = require('jsonwebtoken');
const mongoose = require('mongoose');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const MONGODB_URI = process.env.MONGODB_URI || '';
const ADMIN_USER = process.env.ADMIN_USER || '';
const ADMIN_PASS = process.env.ADMIN_PASS || '';
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');

if (!process.env.JWT_SECRET) {
  console.warn('Warning: JWT_SECRET is not set. Generated a temporary secret (admin sessions reset on restart).');
}
if (!ADMIN_USER || !ADMIN_PASS) {
  console.warn('Warning: ADMIN_USER or ADMIN_PASS is not set. Admin login will remain disabled until configured.');
}

// ---------------------------------------------------------------------------
// Shared Taxonomy (mirrored in public/index.html)
// ---------------------------------------------------------------------------
const DEPARTMENTS = [
  { key: 'deck_nautical', label: 'Deck / Nautical', aliases: ['deck', 'nautical', 'navigation', 'nav', 'bridge'] },
  { key: 'marine_engineering', label: 'Marine Engineering', aliases: ['marine eng', 'engineering', 'engine', 'machinery'] },
  { key: 'administration', label: 'Academy Admin', aliases: ['admin', 'administration', 'commandant', 'adjutant', 'office'] },
  { key: 'academic', label: 'Academic / General', aliases: ['academic', 'instructor', 'faculty', 'general', 'lecture'] },
  { key: 'crewing_shipping', label: 'Shipping / Manning', aliases: ['shipping', 'manning', 'crewing', 'operations', 'hr'] },
  { key: 'other', label: 'Other', aliases: [] },
];

const CATEGORIES = [
  { key: 'cadet', label: 'Cadets', aliases: ['cadet', 'batch', 'student', '6th'] },
  { key: 'faculty', label: 'Faculty & Instructors', aliases: ['faculty', 'instructor', 'teacher', 'lecturer', 'captain', 'chief'] },
  { key: 'staff', label: 'Academy Staff', aliases: ['staff', 'admin', 'office', 'official'] },
  { key: 'shipping_company', label: 'Shipping Companies', aliases: ['shipping', 'company', 'owner', 'vessel', 'line'] },
  { key: 'manning_agency', label: 'Manning Agencies', aliases: ['manning', 'crewing', 'agency', 'recruiter'] },
  { key: 'emergency', label: 'Emergency', aliases: ['emergency', 'urgent', 'medical', 'hospital', 'security', 'fire'] },
  { key: 'alumni', label: 'Alumni / Seniors', aliases: ['alumni', 'senior', 'ex-cadet'] },
  { key: 'other', label: 'Other', aliases: [] },
];

const VALID_DEPT_KEYS = new Set(DEPARTMENTS.map((d) => d.key));
const VALID_CAT_KEYS = new Set(CATEGORIES.map((c) => c.key));

// ---------------------------------------------------------------------------
// Helpers & Sanitizers
// ---------------------------------------------------------------------------
const escapeRegex = (s = '') => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const isValidId = (id) => typeof id === 'string' && /^[a-fA-F0-9]{24}$/.test(id) && mongoose.isValidObjectId(id);

function timingSafeEqualStr(a, b) {
  const ha = crypto.createHash('sha256').update(String(a || '')).digest();
  const hb = crypto.createHash('sha256').update(String(b || '')).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function normalizeDeptKey(val = '') {
  const s = String(val || '').trim().toLowerCase();
  if (!s) return '';
  if (VALID_DEPT_KEYS.has(s)) return s;
  const hit = DEPARTMENTS.find(
    (d) => d.label.toLowerCase() === s || d.aliases.some((a) => s.includes(a))
  );
  return hit ? hit.key : 'other';
}

function normalizeCatKey(val = '', isEmergency = false) {
  const s = String(val || '').trim().toLowerCase();
  if (!s) return isEmergency ? 'emergency' : 'other';
  if (VALID_CAT_KEYS.has(s)) return s;
  const hit = CATEGORIES.find(
    (c) => c.label.toLowerCase() === s || c.aliases.some((a) => s.includes(a))
  );
  return hit ? hit.key : 'other';
}

function normalizePhoneKey(raw = '') {
  const digits = String(raw || '').replace(/\D/g, '');
  if (digits.length < 6) return '';
  if (digits.startsWith('880') && digits.length >= 13) return digits.slice(3);
  if (digits.startsWith('0') && digits.length === 11) return digits.slice(1);
  return digits;
}

function cleanPhoto(raw = '') {
  const s = String(raw || '').trim();
  if (!s) return '';
  if (/^https?:\/\//i.test(s) && s.length <= 2000) return s;
  if (/^data:image\/(jpeg|jpg|png|webp|gif);base64,[A-Za-z0-9+/=\s]+$/i.test(s) && s.length <= 450000) {
    return s.replace(/\s+/g, '');
  }
  return '';
}

function cleanPhones(input, fallbackPhone = '') {
  const out = [];
  const seen = new Set();
  const list = Array.isArray(input) ? input : [];
  for (const item of list) {
    const number = String(typeof item === 'object' && item !== null ? item.number : item || '').trim().slice(0, 40);
    const label = String(typeof item === 'object' && item !== null ? item.label || 'Mobile' : 'Mobile').trim().slice(0, 20) || 'Mobile';
    if (!number) continue;
    const key = normalizePhoneKey(number) || number.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ label, number });
  }
  if (!out.length && fallbackPhone) {
    const num = String(fallbackPhone).trim().slice(0, 40);
    if (num) out.push({ label: 'Mobile', number: num });
  }
  return out;
}

function cleanTags(input) {
  const arr = Array.isArray(input)
    ? input
    : typeof input === 'string'
      ? input.split(',')
      : [];
  const out = [];
  const seen = new Set();
  for (const raw of arr) {
    const tag = String(raw || '').trim().slice(0, 28);
    const key = tag.toLowerCase();
    if (!tag || seen.has(key)) continue;
    seen.add(key);
    out.push(tag);
    if (out.length >= 10) break;
  }
  return out;
}

function parseDateOrNull(val) {
  if (!val) return null;
  const d = new Date(val);
  return Number.isNaN(d.getTime()) ? null : d;
}

function buildContactPayload(body = {}, { allowFeatured = false, fallbackCat = 'other', fallbackDept = '' } = {}) {
  const isEmergency = Boolean(body.isEmergency ?? body.emergency);
  const deptRaw = body.department !== undefined ? body.department : fallbackDept;
  const department = deptRaw ? normalizeDeptKey(deptRaw) : '';
  const departmentOther = department === 'other'
    ? String(body.departmentOther || (VALID_DEPT_KEYS.has(String(deptRaw).toLowerCase()) ? '' : deptRaw) || '').trim().slice(0, 60)
    : '';
  const category = body.category !== undefined && String(body.category).trim() !== ''
    ? normalizeCatKey(body.category, isEmergency)
    : normalizeCatKey(fallbackCat, isEmergency);

  const data = {
    name: String(body.name || '').trim().slice(0, 120),
    wing: String(body.wing || '').trim().slice(0, 60),
    rank: String(body.rank || '').trim().slice(0, 80),
    cadetNo: String(body.cadetNo || '').trim().slice(0, 40),
    phones: cleanPhones(body.phones, body.phone),
    whatsapp: String(body.whatsapp || '').trim().slice(0, 40),
    email: String(body.email || '').trim().slice(0, 120),
    company: String(body.company || '').trim().slice(0, 140),
    portCity: String(body.portCity || '').trim().slice(0, 100),
    notes: String(body.notes || '').trim().slice(0, 1500),
    photo: cleanPhoto(body.photo ?? body.photoUrl),
    isEmergency,
    category,
    department,
    departmentOther,
    tags: cleanTags(body.tags),
  };

  if (allowFeatured) {
    data.isFeatured = Boolean(body.isFeatured ?? body.featured);
    const ord = Number(body.featuredOrder);
    data.featuredOrder = Number.isFinite(ord) ? Math.max(0, Math.min(9999, Math.floor(ord))) : 999;
    data.featuredLabel = String(body.featuredLabel || '').trim().slice(0, 36);
    data.featuredUntil = parseDateOrNull(body.featuredUntil);
  }

  return data;
}

function serializeContact(doc) {
  const obj = typeof doc.toObject === 'function' ? doc.toObject() : { ...doc };
  const isEmergency = Boolean(obj.isEmergency ?? obj.emergency);
  const isFeaturedRaw = Boolean(obj.isFeatured ?? obj.featured);
  const featuredUntil = obj.featuredUntil ? new Date(obj.featuredUntil) : null;
  const isExpired = Boolean(featuredUntil && !Number.isNaN(featuredUntil.getTime()) && featuredUntil.getTime() <= Date.now());
  const phones = cleanPhones(obj.phones, obj.phone);
  const category = obj.category ? normalizeCatKey(obj.category, isEmergency) : (isEmergency ? 'emergency' : 'other');
  const department = obj.department ? normalizeDeptKey(obj.department) : '';

  return {
    id: String(obj._id),
    name: obj.name || '',
    wing: obj.wing || '',
    rank: obj.rank || '',
    cadetNo: obj.cadetNo || '',
    phones,
    whatsapp: obj.whatsapp || '',
    email: obj.email || '',
    company: obj.company || '',
    portCity: obj.portCity || '',
    notes: obj.notes || '',
    photo: cleanPhoto(obj.photo || obj.photoUrl || ''),
    isEmergency,
    isFeatured: isFeaturedRaw,
    isCurrentlyFeatured: isFeaturedRaw && !isExpired,
    featuredOrder: Number.isFinite(Number(obj.featuredOrder)) ? Number(obj.featuredOrder) : 999,
    featuredLabel: obj.featuredLabel || '',
    featuredUntil: featuredUntil && !Number.isNaN(featuredUntil.getTime()) ? featuredUntil.toISOString() : null,
    category,
    department,
    departmentOther: department === 'other' ? (obj.departmentOther || '') : '',
    tags: Array.isArray(obj.tags) ? obj.tags : [],
    createdAt: obj.createdAt || null,
    updatedAt: obj.updatedAt || null,
  };
}

// ---------------------------------------------------------------------------
// Mongoose Schemas (strict: false keeps any legacy fields intact)
// ---------------------------------------------------------------------------
const phoneSchema = new mongoose.Schema(
  {
    label: { type: String, default: 'Mobile' },
    number: { type: String, required: true },
  },
  { _id: false }
);

const contactSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true, index: true },
    wing: { type: String, default: '' },
    rank: { type: String, default: '' },
    cadetNo: { type: String, default: '' },
    phones: { type: [phoneSchema], default: [] },
    whatsapp: { type: String, default: '' },
    email: { type: String, default: '' },
    company: { type: String, default: '' },
    portCity: { type: String, default: '' },
    notes: { type: String, default: '' },
    photo: { type: String, default: '' },
    isEmergency: { type: Boolean, default: false, index: true },
    category: { type: String, default: 'other', index: true },
    department: { type: String, default: '', index: true },
    departmentOther: { type: String, default: '' },
    tags: { type: [String], default: [] },
    isFeatured: { type: Boolean, default: false, index: true },
    featuredOrder: { type: Number, default: 999 },
    featuredLabel: { type: String, default: '', maxlength: 36 },
    featuredUntil: { type: Date, default: null },
  },
  { timestamps: true, strict: false }
);

const changeRequestSchema = new mongoose.Schema(
  {
    type: { type: String, enum: ['create', 'update'], required: true },
    targetId: { type: String, default: '' },
    targetName: { type: String, default: '' },
    payload: { type: mongoose.Schema.Types.Mixed, required: true },
    submittedBy: { type: String, default: 'Anonymous' },
    message: { type: String, default: '' },
    status: { type: String, enum: ['pending', 'approved', 'rejected'], default: 'pending', index: true },
    reviewedBy: { type: String, default: '' },
    reviewedAt: { type: Date, default: null },
  },
  { timestamps: true }
);

const auditLogSchema = new mongoose.Schema(
  {
    action: { type: String, required: true, index: true },
    actor: { type: String, default: 'admin' },
    targetId: { type: String, default: '' },
    summary: { type: String, default: '' },
    meta: { type: mongoose.Schema.Types.Mixed, default: null },
  },
  { timestamps: true }
);

const Contact = mongoose.model('Contact', contactSchema);
const ChangeRequest = mongoose.model('ChangeRequest', changeRequestSchema);
const AuditLog = mongoose.model('AuditLog', auditLogSchema);

async function logAudit(action, actor, summary, targetId = '', meta = null) {
  try {
    await AuditLog.create({ action, actor: actor || 'admin', targetId: String(targetId || ''), summary, meta });
  } catch (err) {
    console.error('Audit log error:', err.message);
  }
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------
app.use(express.json({ limit: '10mb' }));
app.use(express.static(path.join(__dirname, 'public')));

function requireAdmin(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
  if (!token) return res.status(401).json({ error: 'Authentication required' });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    if (decoded.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
    req.user = decoded;
    next();
  } catch {
    return res.status(401).json({ error: 'Session expired. Please sign in again.' });
  }
}

// ---------------------------------------------------------------------------
// Public Routes
// ---------------------------------------------------------------------------
app.get('/api/health', (_req, res) => {
  res.json({ ok: true, dbReady: mongoose.connection.readyState === 1 });
});

app.get('/api/meta/taxonomy', async (_req, res) => {
  const docs = await Contact.find({}, { category: 1, department: 1, isEmergency: 1, emergency: 1, isFeatured: 1, featured: 1, featuredUntil: 1 }).lean();
  const catCounts = Object.fromEntries(CATEGORIES.map((c) => [c.key, 0]));
  const deptCounts = Object.fromEntries(DEPARTMENTS.map((d) => [d.key, 0]));
  deptCounts[''] = 0;

  let featuredCount = 0;
  let emergencyCount = 0;
  const now = Date.now();

  for (const d of docs) {
    const em = Boolean(d.isEmergency ?? d.emergency);
    if (em) emergencyCount++;
    const cat = d.category ? normalizeCatKey(d.category, em) : (em ? 'emergency' : 'other');
    catCounts[cat] = (catCounts[cat] || 0) + 1;
    const dept = d.department ? normalizeDeptKey(d.department) : '';
    deptCounts[dept] = (deptCounts[dept] || 0) + 1;
    const feat = Boolean(d.isFeatured ?? d.featured);
    const exp = d.featuredUntil && new Date(d.featuredUntil).getTime() <= now;
    if (feat && !exp) featuredCount++;
  }

  res.json({
    categories: CATEGORIES,
    departments: DEPARTMENTS,
    counts: catCounts,
    deptCounts,
    total: docs.length,
    featuredCount,
    emergencyCount,
  });
});

app.get('/api/contacts', async (req, res) => {
  const q = req.query || {};
  const docs = await Contact.find({}).lean();
  let list = docs.map(serializeContact);

  if (q.category && q.category !== 'all') {
    if (q.category === 'emergency') {
      list = list.filter((c) => c.category === 'emergency' || c.isEmergency);
    } else {
      list = list.filter((c) => c.category === q.category);
    }
  }
  if (q.department && q.department !== 'all') {
    if (q.department === 'unassigned') {
      list = list.filter((c) => !c.department);
    } else {
      list = list.filter((c) => c.department === q.department);
    }
  }
  if (q.featured === 'true') {
    list = list.filter((c) => c.isCurrentlyFeatured);
  }
  if (q.emergency === 'true') {
    list = list.filter((c) => c.isEmergency || c.category === 'emergency');
  }
  if (q.hasPhoto === 'true') {
    list = list.filter((c) => Boolean(c.photo));
  }
  if (q.search && String(q.search).trim()) {
    const tokens = String(q.search).trim().toLowerCase().split(/\s+/).filter(Boolean);
    list = list.filter((c) => {
      const hay = [
        c.name, c.rank, c.cadetNo, c.wing, c.email, c.whatsapp,
        c.company, c.portCity, c.notes, c.featuredLabel,
        c.category, c.department, c.departmentOther,
        ...(c.tags || []),
        ...(c.phones || []).map((p) => p.number),
      ].join(' ').toLowerCase();
      return tokens.every((t) => hay.includes(t));
    });
  }

  const sort = String(q.sort || 'featured_name');
  const deptRank = (key) => {
    const i = DEPARTMENTS.findIndex((d) => d.key === key);
    return i === -1 ? 99 : i;
  };
  list.sort((a, b) => {
    if (sort === 'name_asc') return a.name.localeCompare(b.name);
    if (sort === 'name_desc') return b.name.localeCompare(a.name);
    if (sort === 'cadet_asc') {
      if (!a.cadetNo && !b.cadetNo) return a.name.localeCompare(b.name);
      if (!a.cadetNo) return 1;
      if (!b.cadetNo) return -1;
      return a.cadetNo.localeCompare(b.cadetNo, undefined, { numeric: true });
    }
    if (sort === 'department') {
      const d = deptRank(a.department) - deptRank(b.department);
      return d !== 0 ? d : a.name.localeCompare(b.name);
    }
    if (sort === 'recent') {
      return new Date(b.updatedAt || 0).getTime() - new Date(a.updatedAt || 0).getTime();
    }
    // Default: featured_name
    if (a.isCurrentlyFeatured !== b.isCurrentlyFeatured) return a.isCurrentlyFeatured ? -1 : 1;
    if (a.isCurrentlyFeatured && b.isCurrentlyFeatured && a.featuredOrder !== b.featuredOrder) {
      return a.featuredOrder - b.featuredOrder;
    }
    return a.name.localeCompare(b.name);
  });

  res.json({ contacts: list, total: list.length });
});

app.get('/api/contacts/:id', async (req, res) => {
  if (!isValidId(req.params.id)) return res.status(400).json({ error: 'Invalid contact ID' });
  const doc = await Contact.findById(req.params.id).lean();
  if (!doc) return res.status(404).json({ error: 'Contact not found' });
  res.json(serializeContact(doc));
});

// Public suggestion / change request
app.post('/api/change-requests', async (req, res) => {
  const { type, targetId, payload, submittedBy, message } = req.body || {};
  if (type !== 'create' && type !== 'update') {
    return res.status(400).json({ error: 'Invalid request type' });
  }
  let targetName = '';
  if (type === 'update') {
    if (!isValidId(targetId)) return res.status(400).json({ error: 'Invalid contact ID' });
    const existing = await Contact.findById(targetId).lean();
    if (!existing) return res.status(404).json({ error: 'Target contact not found' });
    targetName = existing.name || '';
  }

  const clean = buildContactPayload(payload || {}, { allowFeatured: false });
  if (!clean.name) return res.status(400).json({ error: 'Name is required' });

  const reqDoc = await ChangeRequest.create({
    type,
    targetId: type === 'update' ? targetId : '',
    targetName,
    payload: clean,
    submittedBy: String(submittedBy || 'Anonymous').trim().slice(0, 80) || 'Anonymous',
    message: String(message || '').trim().slice(0, 400),
    status: 'pending',
  });

  res.status(201).json({ id: String(reqDoc._id), status: reqDoc.status });
});

// ---------------------------------------------------------------------------
// Auth Routes
// ---------------------------------------------------------------------------
app.post('/api/auth/login', (req, res) => {
  if (!ADMIN_USER || !ADMIN_PASS) {
    return res.status(503).json({ error: 'Admin credentials are not configured on the server.' });
  }
  const { username, password } = req.body || {};
  const okUser = timingSafeEqualStr(username, ADMIN_USER);
  const okPass = timingSafeEqualStr(password, ADMIN_PASS);
  if (!okUser || !okPass) {
    return res.status(401).json({ error: 'Invalid username or password' });
  }
  const token = jwt.sign({ username: ADMIN_USER, role: 'admin' }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: { username: ADMIN_USER, role: 'admin' } });
});

app.get('/api/auth/me', requireAdmin, (req, res) => {
  res.json({ user: { username: req.user.username, role: req.user.role } });
});

// ---------------------------------------------------------------------------
// Admin Contact Routes
// ---------------------------------------------------------------------------
app.post('/api/contacts', requireAdmin, async (req, res) => {
  const payload = buildContactPayload(req.body || {}, { allowFeatured: true });
  if (!payload.name) return res.status(400).json({ error: 'Name is required' });

  const created = await Contact.create(payload);
  await logAudit('CREATE_CONTACT', req.user.username, `Added "${created.name}"`, created._id);
  res.status(201).json(serializeContact(created));
});

app.put('/api/contacts/:id', requireAdmin, async (req, res) => {
  if (!isValidId(req.params.id)) return res.status(400).json({ error: 'Invalid contact ID' });
  const payload = buildContactPayload(req.body || {}, { allowFeatured: true });
  if (!payload.name) return res.status(400).json({ error: 'Name is required' });

  const updated = await Contact.findByIdAndUpdate(
    req.params.id,
    { $set: payload },
    { returnDocument: 'after' }
  );
  if (!updated) return res.status(404).json({ error: 'Contact not found' });

  await logAudit('UPDATE_CONTACT', req.user.username, `Updated "${updated.name}"`, updated._id);
  res.json(serializeContact(updated));
});

app.patch('/api/contacts/:id/featured', requireAdmin, async (req, res) => {
  if (!isValidId(req.params.id)) return res.status(400).json({ error: 'Invalid contact ID' });
  const body = req.body || {};
  const $set = {};

  if (typeof body.isFeatured === 'boolean') {
    $set.isFeatured = body.isFeatured;
    $set.featured = body.isFeatured; // keep legacy key aligned
  }
  if (body.featuredOrder !== undefined) {
    const ord = Number(body.featuredOrder);
    if (Number.isFinite(ord)) $set.featuredOrder = Math.max(0, Math.min(9999, Math.floor(ord)));
  }
  if (typeof body.featuredLabel === 'string') {
    $set.featuredLabel = body.featuredLabel.trim().slice(0, 36);
  }
  if (body.featuredUntil !== undefined) {
    $set.featuredUntil = parseDateOrNull(body.featuredUntil);
  }

  if (!Object.keys($set).length) return res.status(400).json({ error: 'No featured fields provided' });

  const updated = await Contact.findByIdAndUpdate(
    req.params.id,
    { $set },
    { returnDocument: 'after' }
  );
  if (!updated) return res.status(404).json({ error: 'Contact not found' });

  await logAudit(
    'UPDATE_FEATURED',
    req.user.username,
    `Featured update on "${updated.name}" (pinned=${Boolean(updated.isFeatured)}, order=${updated.featuredOrder}${updated.featuredLabel ? `, label="${updated.featuredLabel}"` : ''})`,
    updated._id
  );
  res.json(serializeContact(updated));
});

app.delete('/api/contacts/:id', requireAdmin, async (req, res) => {
  if (!isValidId(req.params.id)) return res.status(400).json({ error: 'Invalid contact ID' });
  const deleted = await Contact.findByIdAndDelete(req.params.id);
  if (!deleted) return res.status(404).json({ error: 'Contact not found' });

  await logAudit('DELETE_CONTACT', req.user.username, `Deleted "${deleted.name}"`, deleted._id);
  res.json({ ok: true, id: req.params.id });
});

app.post('/api/contacts/bulk-classify', requireAdmin, async (req, res) => {
  const { ids = [], category, department, departmentOther } = req.body || {};
  const validIds = Array.isArray(ids) ? ids.filter(isValidId) : [];
  if (!validIds.length) return res.status(400).json({ error: 'No valid contacts selected' });

  const $set = {};
  if (category !== undefined && category !== '' && VALID_CAT_KEYS.has(category)) {
    $set.category = category;
  }
  if (department !== undefined && department !== '__keep__') {
    $set.department = department ? normalizeDeptKey(department) : '';
    $set.departmentOther = $set.department === 'other' ? String(departmentOther || '').trim().slice(0, 60) : '';
  }
  if (!Object.keys($set).length) return res.status(400).json({ error: 'Choose a category or department to apply' });

  const result = await Contact.updateMany({ _id: { $in: validIds } }, { $set });
  await logAudit(
    'BULK_CLASSIFY',
    req.user.username,
    `Classified ${result.modifiedCount} contact(s): ${JSON.stringify($set)}`,
    '',
    { idsCount: validIds.length, update: $set }
  );
  res.json({ ok: true, modifiedCount: result.modifiedCount });
});

// Unified Dry-Run & Commit Import for .vcf parsed arrays and .json backups
app.post('/api/contacts/import', requireAdmin, async (req, res) => {
  const {
    contacts = [],
    source = 'vcf',
    dryRun = true,
    conflictMode = 'skip', // 'skip' | 'merge' | 'create'
    defaultCategory = 'other',
    defaultDepartment = '',
    defaultDepartmentOther = '',
    defaultTags = [],
  } = req.body || {};

  if (!Array.isArray(contacts) || !contacts.length) {
    return res.status(400).json({ error: 'No contacts found to import' });
  }
  if (contacts.length > 2000) {
    return res.status(400).json({ error: 'Maximum 2,000 contacts per import batch' });
  }

  const existingDocs = await Contact.find({}).lean();
  const byPhone = new Map();
  const byEmail = new Map();
  const byName = new Map();

  for (const doc of existingDocs) {
    const phones = cleanPhones(doc.phones, doc.phone);
    for (const p of phones) {
      const k = normalizePhoneKey(p.number);
      if (k && !byPhone.has(k)) byPhone.set(k, doc);
    }
    if (doc.email) {
      const ek = String(doc.email).trim().toLowerCase();
      if (ek && !byEmail.has(ek)) byEmail.set(ek, doc);
    }
    if (doc.name) {
      const nk = String(doc.name).trim().toLowerCase();
      if (nk && !byName.has(nk)) byName.set(nk, doc);
    }
  }

  const safeDefaultCat = VALID_CAT_KEYS.has(defaultCategory) ? defaultCategory : 'other';
  const safeDefaultDept = defaultDepartment ? normalizeDeptKey(defaultDepartment) : '';
  const extraTags = cleanTags(defaultTags);
  const mode = ['skip', 'merge', 'create'].includes(conflictMode) ? conflictMode : 'skip';

  const plan = { create: [], merge: [], skip: [], invalid: [] };

  for (let i = 0; i < contacts.length; i++) {
    const raw = contacts[i];
    if (!raw || typeof raw !== 'object') {
      plan.invalid.push({ index: i + 1, reason: 'Invalid entry' });
      continue;
    }
    const clean = buildContactPayload(raw, {
      allowFeatured: source === 'json',
      fallbackCat: safeDefaultCat,
      fallbackDept: safeDefaultDept,
    });
    if (!clean.name) {
      plan.invalid.push({ index: i + 1, reason: 'Missing name' });
      continue;
    }
    if (safeDefaultDept === 'other' && !clean.departmentOther && defaultDepartmentOther) {
      clean.departmentOther = String(defaultDepartmentOther).trim().slice(0, 60);
    }
    if (extraTags.length) {
      clean.tags = cleanTags([...clean.tags, ...extraTags]);
    }
    if (source === 'vcf' && raw.category === undefined) {
      clean.category = clean.isEmergency ? 'emergency' : safeDefaultCat;
    }
    if (source === 'vcf' && !clean.department && safeDefaultDept) {
      clean.department = safeDefaultDept;
    }

    // Match against existing records
    let match = null;
    for (const p of clean.phones) {
      const k = normalizePhoneKey(p.number);
      if (k && byPhone.has(k)) { match = byPhone.get(k); break; }
    }
    if (!match && clean.email) {
      match = byEmail.get(clean.email.toLowerCase()) || null;
    }
    if (!match && !clean.phones.length && !clean.email) {
      match = byName.get(clean.name.toLowerCase()) || null;
    }

    if (match && mode === 'skip') {
      plan.skip.push({ name: clean.name, matchedName: match.name });
    } else if (match && mode === 'merge') {
      plan.merge.push({ targetId: match._id, targetName: match.name, incoming: clean });
    } else {
      plan.create.push(clean);
      // Track within same batch to prevent self-duplication if skipping/merging
      for (const p of clean.phones) {
        const k = normalizePhoneKey(p.number);
        if (k && !byPhone.has(k)) byPhone.set(k, { _id: null, name: clean.name });
      }
    }
  }

  if (dryRun) {
    return res.json({
      dryRun: true,
      summary: {
        toCreate: plan.create.length,
        toMerge: plan.merge.length,
        toSkip: plan.skip.length,
        invalid: plan.invalid.length,
      },
      preview: {
        create: plan.create.slice(0, 20).map((c) => ({
          name: c.name,
          phoneCount: c.phones.length,
          category: c.category,
          department: c.department,
        })),
        merge: plan.merge.slice(0, 20).map((m) => ({
          name: m.incoming.name,
          matchedName: m.targetName,
        })),
        skip: plan.skip.slice(0, 20),
        invalid: plan.invalid.slice(0, 20),
      },
    });
  }

  // Commit creates
  let createdCount = 0;
  if (plan.create.length) {
    const inserted = await Contact.insertMany(plan.create, { ordered: false });
    createdCount = inserted.length;
  }

  // Commit merges
  let mergedCount = 0;
  for (const item of plan.merge) {
    if (!item.targetId) continue;
    const doc = await Contact.findById(item.targetId);
    if (!doc) continue;

    const mergedPhones = cleanPhones(doc.phones, doc.phone);
    const seen = new Set(mergedPhones.map((p) => normalizePhoneKey(p.number) || p.number.toLowerCase()));
    for (const p of item.incoming.phones) {
      const k = normalizePhoneKey(p.number) || p.number.toLowerCase();
      if (!seen.has(k)) {
        mergedPhones.push(p);
        seen.add(k);
      }
    }
    doc.phones = mergedPhones;

    if (!doc.wing && item.incoming.wing) doc.wing = item.incoming.wing;
    if (!doc.rank && item.incoming.rank) doc.rank = item.incoming.rank;
    if (!doc.cadetNo && item.incoming.cadetNo) doc.cadetNo = item.incoming.cadetNo;
    if (!doc.whatsapp && item.incoming.whatsapp) doc.whatsapp = item.incoming.whatsapp;
    if (!doc.email && item.incoming.email) doc.email = item.incoming.email;
    if (!doc.company && item.incoming.company) doc.company = item.incoming.company;
    if (!doc.portCity && item.incoming.portCity) doc.portCity = item.incoming.portCity;
    if (!doc.photo && !doc.photoUrl && item.incoming.photo) doc.photo = item.incoming.photo;
    if (!doc.department && item.incoming.department) {
      doc.department = item.incoming.department;
      doc.departmentOther = item.incoming.departmentOther;
    }
    if ((!doc.category || doc.category === 'other') && item.incoming.category !== 'other') {
      doc.category = item.incoming.category;
    }
    if (item.incoming.tags?.length) {
      doc.tags = cleanTags([...(doc.tags || []), ...item.incoming.tags]);
    }
    if (item.incoming.notes && !String(doc.notes || '').includes(item.incoming.notes)) {
      doc.notes = [doc.notes, item.incoming.notes].filter(Boolean).join('\n').slice(0, 1500);
    }
    await doc.save();
    mergedCount++;
  }

  await logAudit(
    source === 'json' ? 'IMPORT_JSON' : 'IMPORT_VCF',
    req.user.username,
    `Imported (${source.toUpperCase()}): ${createdCount} created, ${mergedCount} merged, ${plan.skip.length} skipped, ${plan.invalid.length} invalid`
  );

  res.json({
    dryRun: false,
    summary: {
      created: createdCount,
      merged: mergedCount,
      skipped: plan.skip.length,
      invalid: plan.invalid.length,
    },
  });
});

// ---------------------------------------------------------------------------
// Admin Change Requests & Audit Logs
// ---------------------------------------------------------------------------
app.get('/api/change-requests', requireAdmin, async (req, res) => {
  const status = String((req.query && req.query.status) || 'all');
  const filter = ['pending', 'approved', 'rejected'].includes(status) ? { status } : {};
  const list = await ChangeRequest.find(filter).sort({ createdAt: -1 }).limit(150).lean();
  res.json({
    requests: list.map((r) => ({ ...r, id: String(r._id) })),
    pendingCount: await ChangeRequest.countDocuments({ status: 'pending' }),
  });
});

app.post('/api/change-requests/:id/approve', requireAdmin, async (req, res) => {
  if (!isValidId(req.params.id)) return res.status(400).json({ error: 'Invalid request ID' });
  const reqDoc = await ChangeRequest.findById(req.params.id);
  if (!reqDoc) return res.status(404).json({ error: 'Request not found' });
  if (reqDoc.status !== 'pending') return res.status(400).json({ error: 'Request already reviewed' });

  const clean = buildContactPayload(reqDoc.payload || {}, { allowFeatured: false });
  if (!clean.name) return res.status(400).json({ error: 'Suggested contact name is empty' });

  let saved = null;
  if (reqDoc.type === 'update' && isValidId(reqDoc.targetId)) {
    saved = await Contact.findByIdAndUpdate(
      reqDoc.targetId,
      { $set: clean },
      { returnDocument: 'after' }
    );
    if (!saved) return res.status(404).json({ error: 'Original contact no longer exists' });
  } else {
    saved = await Contact.create(clean);
  }

  reqDoc.status = 'approved';
  reqDoc.reviewedBy = req.user.username;
  reqDoc.reviewedAt = new Date();
  await reqDoc.save();

  await logAudit(
    'APPROVE_REQUEST',
    req.user.username,
    `Approved ${reqDoc.type} suggestion for "${saved.name}" (from ${reqDoc.submittedBy})`,
    saved._id
  );
  res.json({ ok: true, contact: serializeContact(saved) });
});

app.post('/api/change-requests/:id/reject', requireAdmin, async (req, res) => {
  if (!isValidId(req.params.id)) return res.status(400).json({ error: 'Invalid request ID' });
  const reqDoc = await ChangeRequest.findById(req.params.id);
  if (!reqDoc) return res.status(404).json({ error: 'Request not found' });
  if (reqDoc.status !== 'pending') return res.status(400).json({ error: 'Request already reviewed' });

  reqDoc.status = 'rejected';
  reqDoc.reviewedBy = req.user.username;
  reqDoc.reviewedAt = new Date();
  await reqDoc.save();

  await logAudit(
    'REJECT_REQUEST',
    req.user.username,
    `Rejected ${reqDoc.type} suggestion for "${reqDoc.payload?.name || reqDoc.targetName}"`,
    reqDoc.targetId
  );
  res.json({ ok: true });
});

app.get('/api/audit-logs', requireAdmin, async (_req, res) => {
  const logs = await AuditLog.find({}).sort({ createdAt: -1 }).limit(150).lean();
  res.json({ logs: logs.map((l) => ({ ...l, id: String(l._id) })) });
});

// Express 5 safe SPA fallback (no unnamed '*' wildcard)
app.use((req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ error: 'Endpoint not found' });
  }
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Global error handler
app.use((err, req, res, _next) => {
  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Upload payload is too large (max 10 MB).' });
  }
  console.error('Server error:', err);
  res.status(err.status || 500).json({ error: err.message || 'Internal server error' });
});

// ---------------------------------------------------------------------------
// Start Server
// ---------------------------------------------------------------------------
async function start() {
  if (!MONGODB_URI) {
    console.error('MONGODB_URI is required. Set it in .env or Render Environment Variables.');
    process.exit(1);
  }
  await mongoose.connect(MONGODB_URI);
  console.log('Connected to data store');
  app.listen(PORT, () => {
    console.log(`BMARContact listening on http://localhost:${PORT}`);
  });
}

start().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
