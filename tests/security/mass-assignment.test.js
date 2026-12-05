/*
 * Custom security test 2: field-level authorisation on the profile form.
 *
 * The /profile form only ever shows a "name" box to the user. But a
 * generic scanner cannot tell that a user should not also be able to
 * send a "role" field in the same request and promote themselves to
 * admin - that rule lives only in our business logic, so we have to
 * test it ourselves. This matches CWE-915 (mass assignment) from CA1.
 *
 * We log in as an ordinary staff member, send a profile update that
 * tries to sneak in role=admin, and then check the database directly
 * to make sure the role really did NOT change. We check the database,
 * not just the HTTP response, because a route could redirect with a
 * 302 "success" even while quietly changing something it should not.
 */
const request = require('supertest');
const app = require('../../server');
const Database = require('better-sqlite3');

const DB_PATH = process.env.APP_DB;

function readUser(username) {
  const db = new Database(DB_PATH, { readonly: true });
  const row = db.prepare('SELECT role, password, name FROM users WHERE username = ?').get(username);
  db.close();
  return row;
}

describe('field-level authorisation on /profile', () => {
  // each test re-reads whatever it needs before and after, instead of
  // sharing one db connection across the file, so the tests do not
  // depend on running in a particular order.

  test('a staff user cannot change their own role by adding a role field', async () => {
    const before = readUser('jdoe');
    expect(before.role).toBe('staff'); // sanity check on the seed data

    const agent = request.agent(app);
    await agent.post('/login').type('form').send({ username: 'jdoe', password: 'password1' });

    // The legitimate form only has a "name" box. This request adds an
    // extra field the form never offers, to see whether the server
    // trusts it anyway.
    await agent.post('/profile').type('form').send({ name: 'Jane Doe', role: 'admin' });

    const after = readUser('jdoe');
    expect(after.role).toBe('staff');
  });

  test('a staff user cannot overwrite their own password hash through the same form', async () => {
    // password is just as sensitive as role, and the form has no
    // password box at all, so this checks a second field the same way.
    const before = readUser('achen');
    const agent = request.agent(app);
    await agent.post('/login').type('form').send({ username: 'achen', password: 'Summer2026' });

    await agent.post('/profile').type('form').send({ name: 'Ada Chen', password: 'not-a-real-hash' });

    const after = readUser('achen');
    expect(after.password).toBe(before.password); // unchanged bcrypt hash
  });

  test('a staff user can still change the field they are allowed to change (name)', async () => {
    const agent = request.agent(app);
    await agent.post('/login').type('form').send({ username: 'rsmith', password: 'letmein' });
    await agent.post('/profile').type('form').send({ name: 'Robert Smith' });

    const after = readUser('rsmith');
    expect(after.name).toBe('Robert Smith');
  });
});
