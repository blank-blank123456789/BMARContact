require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');
const path = require('path');

const app = express();
app.use(express.json({ limit: '5mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const ADMIN_USER = process.env.ADMIN_USER || 'AdminBMAR';
const ADMIN_PASS = process.env.ADMIN_PASS || 'SixthBatch';
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-in-render';

const SEED_CONTACTS = [
  { name: 'Cadet Arif Mahmud', category: 'Deck', phone: '+8801711000001', email: 'arif.bmar6@example.com', role: 'Senior Cadet', notes: 'BMAR 6th Batch' },
  { name: 'Cadet Nabila Rahman', category: 'Engine', phone: '+8801711000002', email: 'nabila.bmar6@example.com', role: 'Senior Cadet', notes: 'BMAR 6th Batch' },
  { name: 'Capt. Tariqul Islam', category: 'Faculty', phone: '+8801711000003', email: 'tariq.bmar@example.com', role: 'Instructor', notes: 'Navigation Wing' },
  { name: 'Admin Desk (Adjutant Office)', category: 'Admin', phone: '+8801711000004', email: 'adjutant.bmar@example.com', role: 'Administration', notes: 'Rangpur Campus' },
  { name: 'Cadet Tanvir Hasan', category: 'Deck', phone: '+8801711000005', email: 'tanvir.bmar6@example.com', role: 'Cadet Captain', notes: 'Batch Coordinator' },
  { name: 'Cadet Sumaiya Akter', category: 'Medical', phone: '+8801711000006', email: 'sumaiya.bmar6@example.com', role: 'First Aid Lead', notes: 'Sickbay Liaison' }
];

const contactSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true },
    category: { type: String, default: 'General', trim: true },
    phone: { type: String, default: '', trim: true },
    email: { type: String, default: '', trim: true },
    role: { type: String, default: '', trim: true },
    notes: { type: String, default: '', trim: true }
  },
  { timestamps: true }
);

const Contact = mongoose.model('Contact', contactSchema);

function requireAdmin(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Session expired' });
  }
}

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, dbConnected: mongoose.connection.readyState === 1 });
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  if (username === ADMIN_USER && password === ADMIN_PASS) {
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
  const rows = await Contact.find().sort({ name: 1 }).lean();
  res.json(rows.map(({ _id, __v, ...rest }) => ({ id: String(_id), ...rest })));
});

app.post('/api/contacts', requireAdmin, async (req, res) => {
  const { name, category, phone, email, role, notes } = req.body || {};
  if (!name || !String(name).trim()) return res.status(400).json({ error: 'Name is required' });
  const doc = await Contact.create({
    name: String(name).trim(),
    category: String(category || 'General').trim(),
    phone: String(phone || '').trim(),
    email: String(email || '').trim(),
    role: String(role || '').trim(),
    notes: String(notes || '').trim()
  });
  res.status(201).json({ id: String(doc._id), name: doc.name, category: doc.category, phone: doc.phone, email: doc.email, role: doc.role, notes: doc.notes });
});

app.put('/api/contacts/:id', requireAdmin, async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: 'Invalid ID' });
  const { name, category, phone, email, role, notes } = req.body || {};
  const doc = await Contact.findByIdAndUpdate(
    req.params.id,
    {
      name: String(name || '').trim(),
      category: String(category || 'General').trim(),
      phone: String(phone || '').trim(),
      email: String(email || '').trim(),
      role: String(role || '').trim(),
      notes: String(notes || '').trim()
    },
    { new: true, runValidators: true }
  ).lean();
  if (!doc) return res.status(404).json({ error: 'Not found' });
  res.json({ id: String(doc._id), name: doc.name, category: doc.category, phone: doc.phone, email: doc.email, role: doc.role, notes: doc.notes });
});

app.delete('/api/contacts/:id', requireAdmin, async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: 'Invalid ID' });
  await Contact.findByIdAndDelete(req.params.id);
  res.json({ ok: true });
});

app.post('/api/contacts/import', requireAdmin, async (req, res) => {
  const { mode = 'merge', contacts = [] } = req.body || {};
  if (!Array.isArray(contacts)) return res.status(400).json({ error: 'Invalid contacts list' });

  const cleaned = contacts
    .map((c) => ({
      name: String(c.name || '').trim(),
      category: String(c.category || 'General').trim(),
      phone: String(c.phone || '').trim(),
      email: String(c.email || '').trim(),
      role: String(c.role || '').trim(),
      notes: String(c.notes || '').trim()
    }))
    .filter((c) => c.name);

  if (mode === 'replace') {
    await Contact.deleteMany({});
  }
  if (cleaned.length > 0) {
    await Contact.insertMany(cleaned);
  }
  res.json({ imported: cleaned.length, mode });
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
  app.listen(port, () => console.log(`BMAR Directory running on port ${port}`));
}

start().catch((err) => {
  console.error('Startup failed:', err.message);
  process.exit(1);
});
