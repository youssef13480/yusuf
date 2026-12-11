'use strict';
const express = require('express'), { DatabaseSync } = require('node:sqlite'), bcrypt = require('bcryptjs'),
  crypto = require('crypto'), path = require('path'), fs = require('fs');

const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
fs.mkdirSync(DATA, { recursive: true });
const db = new DatabaseSync(path.join(DATA, 'yusuf.db'));
db.exec('PRAGMA journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, name TEXT NOT NULL, user TEXT UNIQUE NOT NULL, hash TEXT NOT NULL, role TEXT NOT NULL, perms TEXT NOT NULL DEFAULT '[]');
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, uid TEXT NOT NULL, exp INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS products(id TEXT PRIMARY KEY, name TEXT NOT NULL, bc TEXT NOT NULL DEFAULT '', cost REAL NOT NULL DEFAULT 0, price REAL NOT NULL DEFAULT 0, qty REAL NOT NULL DEFAULT 0, lim REAL NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS products_bc ON products(bc) WHERE bc <> '';
CREATE TABLE IF NOT EXISTS customers(id TEXT PRIMARY KEY, name TEXT NOT NULL, phone TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS suppliers(id TEXT PRIMARY KEY, name TEXT NOT NULL, phone TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS sales(id TEXT PRIMARY KEY, no INTEGER UNIQUE NOT NULL, d TEXT NOT NULL, t TEXT NOT NULL, uname TEXT NOT NULL, items TEXT NOT NULL, total REAL NOT NULL, paid REAL NOT NULL, m TEXT NOT NULL, cid TEXT NOT NULL DEFAULT '', st TEXT NOT NULL DEFAULT 'ok', ikey TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS purchases(id TEXT PRIMARY KEY, no INTEGER UNIQUE NOT NULL, d TEXT NOT NULL, sid TEXT NOT NULL, items TEXT NOT NULL, total REAL NOT NULL, paid REAL NOT NULL, ikey TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS entries(id TEXT PRIMARY KEY, d TEXT NOT NULL, k TEXT NOT NULL, descr TEXT NOT NULL, amt REAL NOT NULL);
CREATE TABLE IF NOT EXISTS payments(id TEXT PRIMARY KEY, d TEXT NOT NULL, k TEXT NOT NULL, ref TEXT NOT NULL, amt REAL NOT NULL);
CREATE INDEX IF NOT EXISTS sales_d ON sales(d);
`);
const tx = fn => { db.exec('BEGIN IMMEDIATE'); try { const r = fn(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; } };
const TABLES = ['settings', 'users', 'products', 'customers', 'suppliers', 'sales', 'purchases', 'entries', 'payments'];
const PERMS = ['pos', 'prod', 'pur', 'cus', 'acc', 'rep', 'set'];
const TZ = process.env.TZ_NAME || 'Africa/Cairo';

const r2 = v => Math.round((Number(v) || 0) * 100) / 100;
const uid = () => crypto.randomBytes(8).toString('hex');
const str = (v, n = 200) => String(v ?? '').trim().slice(0, n);
const bad = (m, s = 400) => { throw { s, m }; };
const one = (sql, ...a) => db.prepare(sql).get(...a);
const hasUsers = () => !!one('SELECT 1 x FROM users LIMIT 1');
function now() {
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-CA', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(new Date()).map(x => [x.type, x.value]));
  return { d: `${p.year}-${p.month}-${p.day}`, t: `${p.hour}:${p.minute}` };
}
const setting = k => (one('SELECT v FROM settings WHERE k=?', k) || {}).v;
const setSetting = (k, v) => db.prepare('INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').run(k, String(v));
const pub = u => ({ id: u.id, name: u.name, user: u.user, role: u.role, perms: JSON.parse(u.perms) });
const custDue = id => r2((one("SELECT COALESCE(SUM(total-paid),0) v FROM sales WHERE cid=? AND st='ok'", id).v) - one("SELECT COALESCE(SUM(amt),0) v FROM payments WHERE k='c' AND ref=?", id).v);
const suppDue = id => r2((one('SELECT COALESCE(SUM(total-paid),0) v FROM purchases WHERE sid=?', id).v) - one("SELECT COALESCE(SUM(amt),0) v FROM payments WHERE k='s' AND ref=?", id).v);

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin' });
  if (req.method !== 'GET' && req.path.startsWith('/api/') && !(req.headers['content-type'] || '').includes('application/json')) return res.status(415).json({ error: 'طلب غير صالح' });
  next();
});
app.use(express.json({ limit: '50mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const cookies = req => Object.fromEntries((req.headers.cookie || '').split(';').map(s => s.trim().split('=')).filter(a => a[0]).map(a => [a[0], decodeURIComponent(a[1] || '')]));
function startSession(req, res, uidv) {
  const token = crypto.randomBytes(32).toString('hex'), days = 7;
  db.prepare('DELETE FROM sessions WHERE exp<?').run(Date.now());
  db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(token, uidv, Date.now() + days * 864e5);
  res.append('Set-Cookie', `sid=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${days * 86400}${req.secure ? '; Secure' : ''}`);
}
function auth(req, res, next) {
  const t = cookies(req).sid;
  const u = t && one('SELECT u.* FROM sessions s JOIN users u ON u.id=s.uid WHERE s.token=? AND s.exp>?', t, Date.now());
  if (!u) return res.status(401).json({ error: 'سجّل الدخول أولًا', setup: !hasUsers() });
  req.u = u; req.perms = JSON.parse(u.perms); next();
}
const need = k => (req, res, next) => (req.u.role === 'admin' || req.perms.includes(k)) ? next() : res.status(403).json({ error: 'ليست لديك صلاحية لهذه العملية' });
const admin = (req, res, next) => req.u.role === 'admin' ? next() : res.status(403).json({ error: 'للمدير فقط' });
const h = fn => (req, res) => {
  try { res.json(tx(() => fn(req, res)) ?? { ok: true }); }
  catch (e) {
    if (e && e.s) return res.status(e.s).json({ error: e.m });
    if (e && /UNIQUE/.test(e.message || '')) return res.status(409).json({ error: 'قيمة مكررة (اسم مستخدم أو باركود مستخدم من قبل)' });
    console.error(e); res.status(500).json({ error: 'خطأ في السيرفر' });
  }
};

/* ---------- Auth ---------- */
const tries = new Map();
function limited(ip) { const a = (tries.get(ip) || []).filter(t => Date.now() - t < 9e5); tries.set(ip, a); return a.length >= 10; }
app.post('/api/setup', h((req, res) => {
  if (hasUsers()) bad('تم إعداد النظام من قبل', 403);
  const b = req.body, user = str(b.user, 40), name = str(b.name, 80) || user, shop = str(b.shop, 100);
  if (!shop || !user || String(b.pass || '').length < 6) bad('أكمل البيانات، وكلمة المرور 6 أحرف على الأقل');
  const id = uid();
  db.prepare("INSERT INTO users VALUES(?,?,?,?,'admin','[]')").run(id, name, user, bcrypt.hashSync(String(b.pass), 10));
  setSetting('shop_name', shop); setSetting('shop_addr', ''); setSetting('shop_phone', ''); setSetting('capital', 0);
  startSession(req, res, id);
}));
app.post('/api/login', (req, res) => {
  const ip = req.ip;
  if (limited(ip)) return res.status(429).json({ error: 'محاولات كثيرة، حاول بعد 15 دقيقة' });
  const u = one('SELECT * FROM users WHERE user=?', str(req.body.user, 40));
  if (!u || !bcrypt.compareSync(String(req.body.pass || ''), u.hash)) { tries.get(ip).push(Date.now()); return res.status(401).json({ error: 'بيانات الدخول غير صحيحة' }); }
  tries.delete(ip); startSession(req, res, u.id); res.json({ ok: true });
});
app.post('/api/logout', (req, res) => {
  const t = cookies(req).sid; if (t) db.prepare('DELETE FROM sessions WHERE token=?').run(t);
  res.append('Set-Cookie', 'sid=; HttpOnly; Path=/; Max-Age=0'); res.json({ ok: true });
});

/* ---------- State ---------- */
app.get('/api/state', auth, (req, res) => {
  const all = s => db.prepare(s).all();
  res.json({
    me: pub(req.u),
    shop: { name: setting('shop_name') || '', addr: setting('shop_addr') || '', phone: setting('shop_phone') || '' },
    capital: Number(setting('capital')) || 0,
    users: req.u.role === 'admin' ? all('SELECT * FROM users').map(pub) : [],
    products: all('SELECT id,name,bc,cost,price,qty,lim AS min FROM products ORDER BY name'),
    customers: all('SELECT id,name,phone FROM customers ORDER BY name'),
    suppliers: all('SELECT id,name,phone FROM suppliers ORDER BY name'),
    sales: all('SELECT id,no,d,t,uname AS "by",items,total,paid,m,cid,st FROM sales ORDER BY no').map(x => ({ ...x, items: JSON.parse(x.items) })),
    purchases: all('SELECT id,no,d,sid,items,total,paid FROM purchases ORDER BY no').map(x => ({ ...x, items: JSON.parse(x.items) })),
    exp: all('SELECT id,d,k,descr AS "desc",amt FROM entries ORDER BY rowid'),
    pay: all('SELECT id,d,k,ref,amt FROM payments ORDER BY rowid')
  });
});

/* ---------- Products ---------- */
app.post('/api/products', auth, need('prod'), h(req => {
  const b = req.body, name = str(b.name, 150), bc = str(b.bc, 60);
  const v = { cost: r2(b.cost), price: r2(b.price), qty: r2(b.qty), lim: r2(b.min) };
  if (!name) bad('أدخل اسم المنتج');
  if (v.cost < 0 || v.price < 0 || v.qty < 0 || v.lim < 0) bad('قيم غير صحيحة');
  if (b.id) {
    if (!one('SELECT 1 x FROM products WHERE id=?', b.id)) bad('المنتج غير موجود', 404);
    db.prepare('UPDATE products SET name=?,bc=?,cost=?,price=?,qty=?,lim=? WHERE id=?').run(name, bc, v.cost, v.price, v.qty, v.lim, b.id);
  } else db.prepare('INSERT INTO products VALUES(?,?,?,?,?,?,?)').run(uid(), name, bc, v.cost, v.price, v.qty, v.lim);
}));
app.delete('/api/products/:id', auth, need('prod'), h(req => { db.prepare('DELETE FROM products WHERE id=?').run(req.params.id); }));

/* ---------- Parties ---------- */
const party = (t, perm) => {
  app.post(`/api/${t}`, auth, need(perm), h(req => {
    const n = str(req.body.name, 100); if (!n) bad('أدخل الاسم');
    db.prepare(`INSERT INTO ${t} VALUES(?,?,?)`).run(uid(), n, str(req.body.phone, 30));
  }));
};
party('customers', 'cus'); party('suppliers', 'pur');
app.delete('/api/customers/:id', auth, need('cus'), h(req => {
  if (one('SELECT 1 x FROM sales WHERE cid=?', req.params.id)) bad('لا يمكن حذف عميل له فواتير');
  db.prepare('DELETE FROM customers WHERE id=?').run(req.params.id);
}));

/* ---------- Sales ---------- */
app.post('/api/sales', auth, need('pos'), h(req => {
  const b = req.body;
  if (b.key) { const ex = one('SELECT id FROM sales WHERE ikey=?', String(b.key)); if (ex) return { id: ex.id }; }
  if (!Array.isArray(b.items) || !b.items.length) bad('الفاتورة فارغة');
  const items = []; let total = 0;
  for (const i of b.items) {
    const p = one('SELECT * FROM products WHERE id=?', i.pid); if (!p) bad('منتج غير موجود');
    const qty = Number(i.qty), price = r2(i.price), disc = r2(i.disc);
    if (!(qty > 0) || price < 0 || disc < 0 || disc > price * qty) bad('بيانات صنف غير صحيحة: ' + p.name);
    if (db.prepare('UPDATE products SET qty=qty-? WHERE id=? AND qty>=?').run(qty, p.id, qty).changes !== 1) bad(`الكمية غير كافية: ${p.name} (المتوفر ${p.qty})`);
    items.push({ pid: p.id, name: p.name, qty, price, disc, cost: p.cost }); total += price * qty - disc;
  }
  total = r2(total);
  const m = ['cash', 'card', 'credit'].includes(b.m) ? b.m : bad('طريقة دفع غير صحيحة');
  const cid = b.cid ? (one('SELECT id FROM customers WHERE id=?', b.cid) || bad('العميل غير موجود')).id : '';
  let paid = total;
  if (m === 'credit') { if (!cid) bad('اختر العميل للبيع الآجل'); paid = r2(b.paid); if (paid < 0 || paid > total) bad('المبلغ المدفوع غير صحيح'); }
  const id = uid(), no = one('SELECT COALESCE(MAX(no),0)+1 n FROM sales').n, n = now();
  db.prepare("INSERT INTO sales VALUES(?,?,?,?,?,?,?,?,?,?,'ok',?)").run(id, no, n.d, n.t, req.u.name, JSON.stringify(items), total, paid, m, cid, b.key ? String(b.key) : null);
  return { id, no };
}));
app.post('/api/sales/:id/return', auth, h(req => {
  if (!(req.u.role === 'admin' || req.perms.includes('pos') || req.perms.includes('rep'))) bad('ليست لديك صلاحية', 403);
  const s = one('SELECT * FROM sales WHERE id=?', req.params.id); if (!s) bad('الفاتورة غير موجودة', 404);
  if (s.st === 'r') bad('الفاتورة مسترجعة من قبل');
  for (const i of JSON.parse(s.items)) db.prepare('UPDATE products SET qty=qty+? WHERE id=?').run(i.qty, i.pid);
  db.prepare("UPDATE sales SET st='r' WHERE id=?").run(s.id);
}));

/* ---------- Purchases ---------- */
app.post('/api/purchases', auth, need('pur'), h(req => {
  const b = req.body;
  if (b.key) { const ex = one('SELECT id FROM purchases WHERE ikey=?', String(b.key)); if (ex) return { id: ex.id }; }
  if (!one('SELECT 1 x FROM suppliers WHERE id=?', b.sid)) bad('اختر المورد');
  if (!Array.isArray(b.items) || !b.items.length) bad('الفاتورة فارغة');
  const items = []; let total = 0;
  for (const i of b.items) {
    const qty = Number(i.qty), cost = r2(i.cost);
    if (!(qty > 0) || cost < 0) bad('بيانات صنف غير صحيحة');
    if (db.prepare('UPDATE products SET qty=qty+?, cost=? WHERE id=?').run(qty, cost, i.pid).changes !== 1) bad('منتج غير موجود');
    items.push({ pid: i.pid, qty, cost }); total += qty * cost;
  }
  total = r2(total); const paid = r2(b.paid);
  if (paid < 0 || paid > total) bad('المبلغ المدفوع غير صحيح');
  const id = uid(), no = one('SELECT COALESCE(MAX(no),0)+1 n FROM purchases').n;
  db.prepare('INSERT INTO purchases VALUES(?,?,?,?,?,?,?,?)').run(id, no, now().d, b.sid, JSON.stringify(items), total, paid, b.key ? String(b.key) : null);
  return { id, no };
}));

/* ---------- Payments / accounts ---------- */
app.post('/api/payments', auth, h(req => {
  const b = req.body, k = b.k === 's' ? 's' : 'c';
  if (!(req.u.role === 'admin' || req.perms.includes(k === 's' ? 'pur' : 'cus'))) bad('ليست لديك صلاحية', 403);
  const due = k === 's' ? suppDue(b.ref) : custDue(b.ref), a = r2(b.amt);
  if (!(a > 0) || a > due + 0.001) bad('المبلغ غير صحيح');
  db.prepare('INSERT INTO payments VALUES(?,?,?,?,?)').run(uid(), now().d, k, b.ref, a);
}));
app.post('/api/expenses', auth, need('acc'), h(req => {
  const b = req.body, a = r2(b.amt), d = str(b.desc, 200);
  if (!(a > 0) || !d) bad('أكمل البيانات');
  db.prepare('INSERT INTO entries VALUES(?,?,?,?,?)').run(uid(), now().d, b.k === 'i' ? 'i' : 'm', d, a);
}));
app.delete('/api/expenses/:id', auth, need('acc'), h(req => { db.prepare('DELETE FROM entries WHERE id=?').run(req.params.id); }));
app.post('/api/capital', auth, need('acc'), h(req => { setSetting('capital', r2(req.body.capital)); }));

/* ---------- Settings / users ---------- */
app.post('/api/shop', auth, admin, h(req => {
  setSetting('shop_name', str(req.body.name, 100) || setting('shop_name')); setSetting('shop_addr', str(req.body.addr, 200)); setSetting('shop_phone', str(req.body.phone, 40));
}));
app.post('/api/users', auth, admin, h(req => {
  const b = req.body, user = str(b.user, 40), name = str(b.name, 80);
  if (!user || !name || String(b.pass || '').length < 6) bad('أكمل البيانات، وكلمة المرور 6 أحرف على الأقل');
  const role = b.role === 'admin' ? 'admin' : 'e', perms = (Array.isArray(b.perms) ? b.perms : []).filter(p => PERMS.includes(p));
  db.prepare('INSERT INTO users VALUES(?,?,?,?,?,?)').run(uid(), name, user, bcrypt.hashSync(String(b.pass), 10), role, JSON.stringify(perms));
}));
app.post('/api/users/:id/password', auth, admin, h(req => {
  if (String(req.body.pass || '').length < 6) bad('كلمة المرور 6 أحرف على الأقل');
  db.prepare('UPDATE users SET hash=? WHERE id=?').run(bcrypt.hashSync(String(req.body.pass), 10), req.params.id);
  db.prepare('DELETE FROM sessions WHERE uid=?').run(req.params.id);
}));
app.delete('/api/users/:id', auth, admin, h(req => {
  if (req.params.id === req.u.id) bad('لا يمكنك حذف حسابك');
  db.prepare('DELETE FROM users WHERE id=?').run(req.params.id); db.prepare('DELETE FROM sessions WHERE uid=?').run(req.params.id);
}));

/* ---------- Backup / restore ---------- */
app.get('/api/backup', auth, admin, (req, res) => {
  const out = {}; for (const t of TABLES) out[t] = db.prepare(`SELECT * FROM ${t}`).all();
  res.set('Content-Disposition', `attachment; filename="yusuf-backup-${now().d}.json"`).json({ app: 'yusuf', v: 1, tables: out });
});
app.post('/api/restore', auth, admin, h(req => {
  const b = req.body; if (!b || b.app !== 'yusuf' || !b.tables) bad('نسخة غير صالحة');
  if (!(b.tables.users || []).some(u => u.role === 'admin')) bad('النسخة لا تحتوي على مدير');
  for (const t of TABLES) {
    const cols = db.prepare(`PRAGMA table_info(${t})`).all().map(c => c.name);
    db.prepare(`DELETE FROM ${t}`).run();
    const ins = db.prepare(`INSERT INTO ${t}(${cols.join(',')}) VALUES(${cols.map(c => '@' + c).join(',')})`);
    for (const row of b.tables[t] || []) ins.run(Object.fromEntries(cols.map(c => [c, row[c] ?? null])));
  }
  db.prepare('DELETE FROM sessions').run();
}));

app.get('/healthz', (q, r) => r.send('ok'));
const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => console.log(`نظام يوسف يعمل على المنفذ ${PORT}`));
