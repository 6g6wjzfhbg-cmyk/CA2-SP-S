/* Create expenses.db with sample data. No real people, no real money. */
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const fs = require('fs');
const path = require('path');

const file = process.env.APP_DB || path.join(__dirname, 'expenses.db');
if (fs.existsSync(file)) {
  fs.unlinkSync(file);
}
const db = new Database(file);
db.exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, name TEXT, role TEXT);
         CREATE TABLE claims (id INTEGER PRIMARY KEY, user_id INTEGER, merchant TEXT,
                              amount REAL, note TEXT, status TEXT);`);

// Fixed: passwords used to be hashed with plain, unsalted MD5. bcrypt
// adds its own random salt and is deliberately slow, so leaked password
// hashes are much harder to crack.
const users = [
  ['jdoe', 'password1', 'Jane Doe', 'staff'],
  ['rsmith', 'letmein', 'Rob Smith', 'staff'],
  ['achen', 'Summer2026', 'Ada Chen', 'finance'],
  ['admin', 'admin', 'System Admin', 'admin'],
];
for (let i = 0; i < users.length; i++) {
  const u = users[i];
  const hashed = bcrypt.hashSync(u[1], 10);
  db.prepare('INSERT INTO users (username, password, name, role) VALUES (?, ?, ?, ?)')
    .run(u[0], hashed, u[2], u[3]);
}

const claims = [
  [1, 'Dublin Coach', 24.5, 'Client visit'],
  [1, 'Aer Lingus', 310, 'Conference travel'],
  [2, 'Tesco', 18.2, 'Team lunch'],
  [3, 'Hotel Riu', 480, 'Offsite accommodation'],
  [4, 'Amazon', 129.99, 'Spare laptop charger'],
];
for (let i = 0; i < claims.length; i++) {
  const c = claims[i];
  db.prepare("INSERT INTO claims (user_id, merchant, amount, note, status) VALUES (?, ?, ?, ?, 'pending')")
    .run(c[0], c[1], c[2], c[3]);
}

fs.mkdirSync(path.join(__dirname, 'receipts'), { recursive: true });
for (let i = 1; i <= 5; i++) {
  fs.writeFileSync(
    path.join(__dirname, 'receipts', 'claim-' + i + '.txt'),
    'Meridian Expenses — receipt for claim ' + i + '\nSample data. Not a real receipt.\n'
  );
}

console.log('seeded:', file);
