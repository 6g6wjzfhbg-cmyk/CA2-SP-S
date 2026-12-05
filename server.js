/*
 * Meridian Expenses — staff expense portal (Express edition).
 * FIXED VERSION — see CA1 report for what changed and why.
 */
const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');

const app = express();
const dbPath = process.env.APP_DB || path.join(__dirname, 'expenses.db');
const db = new Database(dbPath);

// The secret used to be written directly in this file. Now it has to be
// set as an environment variable instead, so it is not sitting in the
// source code where anyone reading the repo (or the old /debug/config
// route) could see it.
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  console.log('Please set the JWT_SECRET environment variable before starting the app.');
  process.exit(1);
}

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());

function currentUser(req) {
  const token = req.cookies.token;
  if (!token) {
    return null;
  }
  try {
    return jwt.verify(token, JWT_SECRET);
  } catch (err) {
    return null;
  }
}

app.get('/', (req, res) => {
  const u = currentUser(req);
  if (!u) {
    return res.redirect('/login');
  }
  // Fixed: the old query pasted the user id straight into the SQL text.
  // Now the id is passed in as a separate parameter (the ? mark), so it
  // can never be read as part of the SQL command.
  const rows = db.prepare('SELECT * FROM claims WHERE user_id = ? ORDER BY id DESC').all(u.uid);
  res.render('index', { claims: rows, user: u });
});

app.get('/login', (req, res) => {
  res.render('login', { error: req.query.e || null });
});

app.post('/login', (req, res) => {
  const username = req.body.username;
  const password = req.body.password;

  // Fixed: username used to be glued directly into the SQL string, which
  // let someone type SQL instead of a username. Using a ? placeholder
  // and passing username as a separate value stops that completely.
  const row = db.prepare('SELECT id, name, role, password FROM users WHERE username = ?').get(username);

  // Fixed: passwords used to be checked by comparing plain MD5 hashes,
  // which is fast to crack if the database ever leaks. bcrypt.compareSync
  // checks the password against a slow, salted hash instead.
  if (!row || !bcrypt.compareSync(password || '', row.password)) {
    return res.redirect('/login?e=' + encodeURIComponent('Invalid username or password.'));
  }

  const token = jwt.sign({ uid: row.id, name: row.name, role: row.role }, JWT_SECRET, { expiresIn: '8h' });

  // Fixed: the cookie used to be set with no extra options at all. Adding
  // httpOnly stops JavaScript on the page from reading the cookie (which
  // matters if an XSS bug like Finding 6 ever gets through), and sameSite
  // stops the cookie being sent along with requests from other websites.
  res.cookie('token', token, { httpOnly: true, sameSite: 'lax' });
  res.redirect('/');
});

app.get('/logout', (req, res) => {
  res.clearCookie('token');
  res.redirect('/login');
});

app.get('/claim/:id', (req, res) => {
  const u = currentUser(req);
  if (!u) {
    return res.redirect('/login');
  }

  const row = db.prepare('SELECT * FROM claims WHERE id = ?').get(req.params.id);
  if (!row) {
    return res.status(404).send('Not found');
  }

  // Fixed: the old code loaded any claim id without checking who it
  // belonged to. Now we only allow it if the claim belongs to the
  // person asking for it, or if they are finance/admin and are allowed
  // to review other people's claims.
  let allowed = false;
  if (row.user_id === u.uid) {
    allowed = true;
  }
  if (u.role === 'finance' || u.role === 'admin') {
    allowed = true;
  }
  if (!allowed) {
    return res.status(403).send('Forbidden');
  }

  res.render('claim', { c: row });
});

app.post('/claim/new', (req, res) => {
  const u = currentUser(req);
  if (!u) {
    return res.redirect('/login');
  }
  const amount = Number(req.body.amount);
  if (!req.body.merchant || isNaN(amount) || amount <= 0) {
    return res.status(400).send('Invalid claim data');
  }
  db.prepare('INSERT INTO claims (user_id, merchant, amount, note, status) VALUES (?, ?, ?, ?, ?)')
    .run(u.uid, req.body.merchant, amount, req.body.note || '', 'pending');
  res.redirect('/');
});

app.get('/receipt', (req, res) => {
  const u = currentUser(req);
  if (!u) {
    return res.redirect('/login');
  }

  const requested = req.query.f || '';

  // Fixed: the old code joined this straight onto the receipts folder,
  // so "../server.js" or "../../../../etc/passwd" could escape the
  // folder completely. First we reject anything containing ".." or a
  // slash, so only a plain file name is allowed through.
  if (requested.indexOf('..') !== -1 || requested.indexOf('/') !== -1 || requested.indexOf('\\') !== -1) {
    return res.status(400).send('Invalid filename');
  }

  const receiptsDir = path.join(__dirname, 'receipts');
  const filePath = path.join(receiptsDir, requested);

  // Belt-and-braces: check the final path really is still inside the
  // receipts folder before we serve it, in case something was missed above.
  if (filePath.indexOf(receiptsDir) !== 0) {
    return res.status(400).send('Invalid filename');
  }

  if (!fs.existsSync(filePath)) {
    return res.status(404).send('Not found');
  }
  res.sendFile(filePath);
});

app.get('/export', (req, res) => {
  const u = currentUser(req);
  if (!u) {
    return res.redirect('/login');
  }
  // Fixed: this route used to have no check at all. Now only finance
  // and admin staff are allowed to export everyone's claims.
  if (u.role !== 'finance' && u.role !== 'admin') {
    return res.status(403).send('Forbidden');
  }

  const month = req.query.month || '2026-09';

  // Fixed: the old code built a shell command using the month value and
  // ran it with exec(), so a value like 2026-09'; rm -rf . ;' could run
  // extra commands on the server. The fix removes the shell completely:
  // we just read the claims straight from the database and build the
  // CSV file ourselves in plain JavaScript.
  const claims = db.prepare('SELECT * FROM claims').all();
  let csv = 'id,user_id,merchant,amount,note,status\n';
  for (let i = 0; i < claims.length; i++) {
    const c = claims[i];
    const merchant = String(c.merchant).split('"').join('""');
    const note = String(c.note).split('"').join('""');
    csv += c.id + ',' + c.user_id + ',"' + merchant + '",' + c.amount + ',"' + note + '",' + c.status + '\n';
  }

  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="expenses-' + month + '.csv"');
  res.send(csv);
});

app.post('/profile', (req, res) => {
  const u = currentUser(req);
  if (!u) {
    return res.redirect('/login');
  }
  // Fixed: the old code took every field the browser sent and wrote it
  // straight into the database, so sending role=admin changed your own
  // role. Now the route only ever updates the name field - nothing else
  // the user sends can reach the database.
  const newName = req.body.name;
  if (newName) {
    db.prepare('UPDATE users SET name = ? WHERE id = ?').run(newName, u.uid);
  }
  res.redirect('/');
});

app.get('/admin/users', (req, res) => {
  const u = currentUser(req);
  if (!u) {
    return res.redirect('/login');
  }
  // Fixed: this page used to have no login or role check at all.
  if (u.role !== 'admin') {
    return res.status(403).send('Forbidden');
  }
  const rows = db.prepare('SELECT id, username, name, role FROM users').all();
  res.render('admin', { users: rows });
});

app.get('/go', (req, res) => {
  const next = req.query.next || '/';
  // Fixed: the old code redirected to whatever "next" was given, even a
  // link to another website, which is useful for phishing. Now we only
  // redirect to a small list of pages that belong to this app.
  if (next === '/' || next === '/login' || next === '/logout') {
    return res.redirect(next);
  }
  res.redirect('/');
});

// Fixed: the old /debug/config route printed the JWT secret and other
// settings for anyone who asked, with no login needed at all. The route
// has simply been removed - a page like this should never exist on a
// server that is reachable by anyone other than the developer.

app.use((req, res) => {
  res.status(404).send('Not found');
});

// Only start listening when this file is run directly (node server.js).
// When a test file does require('../../server'), we just want the app
// object back so supertest can drive it without a real port being used.
if (require.main === module) {
  app.listen(3000, '127.0.0.1', () => {
    console.log('Meridian Expenses (fixed) on http://127.0.0.1:3000');
  });
}

module.exports = app;
