import express from 'express';
import crypto from 'node:crypto';
import { query } from './db.js';

const prod = process.env.NODE_ENV === 'production';
const SECRET = process.env.JWT_SECRET || (prod ? null : 'local-only-secret');
const ADMIN_KEY = process.env.ADMIN_KEY || (prod ? null : 'admin123');
if (!SECRET || !ADMIN_KEY) throw new Error('JWT_SECRET ani ADMIN_KEY set kara');

// Gadya ani dar: fakta ithe badla (website ithunach gheते)
const CARS = [
  { id: 1, name: 'स्विफ्ट डिझायर', icon: '🚗', seats: 4, type: 'सेडान', ac: 'AC', rate: 12 },
  { id: 3, name: 'मारुती अर्टिगा', icon: '🚙', seats: 7, type: 'SUV', ac: 'AC', rate: 15 },
];
const TYPES = ['एकतर्फी', 'परतीचा प्रवास', 'लोकल (८ तास)', 'विमानतळ ट्रान्सफर', 'टूर पॅकेज'];
const STATUS = ['प्रलंबित', 'कन्फर्म', 'पूर्ण', 'रद्द'];

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '20kb' }));
app.use(express.static('public'));

const fail = (status, message) => { throw Object.assign(new Error(message), { status }); };
const text = (v, label, max = 100, optional = false) => {
  const s = typeof v === 'string' ? v.trim() : '';
  if ((!s && !optional) || s.length > max) fail(400, `${label} तपासा.`);
  return s;
};
const phoneOf = v => /^\d{10}$/.test(v) ? v : fail(400, 'मोबाईल नंबर १० अंकी असावा.');
const emailOf = v => {
  const s = text(v, 'ईमेल').toLowerCase();
  return /^\S+@\S+\.\S+$/.test(s) ? s : fail(400, 'ईमेल तपासा.');
};
const intOf = (v, label, max) =>
  Number.isInteger(v) && v >= 1 && v <= max ? v : fail(400, `${label} तपासा.`);

// साधा rate limit: एका IP वरून १५ मिनिटांत ३० विनंत्या
const hits = new Map();
setInterval(() => hits.clear(), 15 * 60 * 1000).unref();
const limit = (req, res, next) => {
  const n = (hits.get(req.ip) || 0) + 1;
  hits.set(req.ip, n);
  n > 30 ? res.status(429).json({ error: 'थोड्या वेळाने प्रयत्न करा.' }) : next();
};

const scrypt = (p, salt) => crypto.scryptSync(p, salt, 32).toString('hex');
const hashPass = p => { const salt = crypto.randomBytes(16).toString('hex'); return `${salt}:${scrypt(p, salt)}`; };
const same = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const checkPass = (p, stored) => { const [salt, h] = stored.split(':'); return same(scrypt(p, salt), h); };

const sign = data => crypto.createHmac('sha256', SECRET).update(data).digest('base64url');
const makeToken = id => {
  const d = Buffer.from(JSON.stringify({ id, exp: Date.now() + 7 * 864e5 })).toString('base64url');
  return `${d}.${sign(d)}`;
};
const auth = (req, res, next) => {
  const [d, s] = (req.get('authorization') || '').replace('Bearer ', '').split('.');
  if (d && s && same(s, sign(d))) {
    const t = JSON.parse(Buffer.from(d, 'base64url'));
    if (t.exp > Date.now()) { req.userId = t.id; return next(); }
  }
  res.status(401).json({ error: 'कृपया पुन्हा लॉगिन करा.' });
};
const admin = (req, res, next) =>
  same(req.get('x-admin-key') || '', ADMIN_KEY) ? next() : res.status(401).json({ error: 'चुकीची admin key.' });

app.get('/api/cars', (req, res) => res.json(CARS));

app.post('/api/register', limit, async (req, res) => {
  const b = req.body || {};
  const name = text(b.name, 'नाव'), phone = phoneOf(b.phone), email = emailOf(b.email);
  if (typeof b.password !== 'string' || b.password.length < 6 || b.password.length > 100) fail(400, 'पासवर्ड किमान ६ अक्षरे.');
  const r = await query('INSERT INTO users(name,phone,email,pass) VALUES($1,$2,$3,$4) ON CONFLICT (email) DO NOTHING RETURNING id',
    [name, phone, email, hashPass(b.password)]);
  if (!r.length) fail(409, 'हा ईमेल आधीच नोंदणीकृत आहे. कृपया लॉगिन करा.');
  res.status(201).json({ ok: true });
});

app.post('/api/login', limit, async (req, res) => {
  const email = emailOf(req.body?.email);
  const [u] = await query('SELECT * FROM users WHERE email=$1', [email]);
  if (!u || typeof req.body.password !== 'string' || !checkPass(req.body.password, u.pass)) fail(401, 'ईमेल किंवा पासवर्ड चुकीचा आहे.');
  res.json({ token: makeToken(u.id), name: u.name, phone: u.phone, email: u.email });
});

app.post('/api/bookings', auth, limit, async (req, res) => {
  const b = req.body || {};
  const car = CARS.find(c => c.id === b.carId) || fail(400, 'गाडी निवडा.');
  const type = TYPES.includes(b.type) ? b.type : fail(400, 'प्रवासाचा प्रकार निवडा.');
  const today = new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Kolkata' });
  if (!/^\d{4}-\d{2}-\d{2}$/.test(b.date) || b.date < today) fail(400, 'तारीख तपासा.');
  if (!/^\d{2}:\d{2}$/.test(b.time)) fail(400, 'वेळ तपासा.');
  const km = intOf(b.km, 'अंतर', 10000);
  const [r] = await query(`INSERT INTO bookings(user_id,name,phone,car,type,from_place,to_place,date,time,km,pax,note,fare)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id`,
    [req.userId, text(b.name, 'नाव'), phoneOf(b.phone), car.name, type, text(b.from, 'पिकअप'), text(b.to, 'ड्रॉप'),
     b.date, b.time, km, intOf(b.pax, 'प्रवासी संख्या', car.seats), text(b.note, 'सूचना', 500, true), km * car.rate]);
  res.status(201).json({ id: r.id });
});

app.get('/api/bookings', auth, async (req, res) =>
  res.json(await query('SELECT * FROM bookings WHERE user_id=$1 ORDER BY id DESC', [req.userId])));

app.post('/api/contacts', limit, async (req, res) => {
  const b = req.body || {};
  await query('INSERT INTO contacts(name,phone,email,subject,message) VALUES($1,$2,$3,$4,$5)',
    [text(b.name, 'नाव'), phoneOf(b.phone), emailOf(b.email), text(b.subject, 'विषय'), text(b.message, 'संदेश', 2000)]);
  res.status(201).json({ ok: true });
});

app.get('/api/admin', limit, admin, async (req, res) => res.json({
  bookings: await query('SELECT * FROM bookings ORDER BY id DESC LIMIT 500'),
  contacts: await query('SELECT * FROM contacts ORDER BY id DESC LIMIT 500'),
}));

app.patch('/api/admin/bookings/:id', limit, admin, async (req, res) => {
  const id = intOf(Number(req.params.id), 'क्रमांक', 2e9);
  if (!STATUS.includes(req.body?.status)) fail(400, 'स्थिती तपासा.');
  const r = await query('UPDATE bookings SET status=$1 WHERE id=$2 RETURNING id', [req.body.status, id]);
  if (!r.length) fail(404, 'बुकिंग सापडले नाही.');
  res.json({ ok: true });
});

app.use((err, req, res, next) => {
  if (!err.status) console.error(err);
  res.status(err.status || 500).json({ error: err.status ? err.message : 'सर्व्हर एरर.' });
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`http://localhost:${port}`));
