/*
 * Custom security test 1: horizontal access control on claim detail.
 *
 * This checks the POLICY, not the code: nobody except the claim's own
 * owner (or finance/admin staff, who are allowed to review claims) should
 * be able to open someone else's expense claim. Generic scanners like
 * ESLint or Semgrep cannot know this rule - it only exists in our heads,
 * so it has to be checked by a test we write ourselves.
 *
 * Known data from seed.js (do not change the seed data without updating
 * this table):
 *   claim 1 and 2 belong to jdoe   (user id 1, role staff)
 *   claim 3          belongs to rsmith (user id 2, role staff)
 *   claim 4          belongs to achen  (user id 3, role finance)
 *   claim 5          belongs to admin  (user id 4, role admin)
 */
const request = require('supertest');
const app = require('../../server');

// These are the seeded test accounts from seed.js. Not real passwords.
const USERS = {
  jdoe: { username: 'jdoe', password: 'password1' },
  rsmith: { username: 'rsmith', password: 'letmein' },
  achen: { username: 'achen', password: 'Summer2026' },
  admin: { username: 'admin', password: 'admin' },
};

// Logs a test user in and gives back an agent that keeps the login
// cookie for every request made with it. "anon" means no login at all.
async function loginAs(who) {
  const agent = request.agent(app);
  if (who === 'anon') {
    return agent;
  }
  await agent.post('/login').type('form').send(USERS[who]);
  return agent;
}

// The policy, written down as data: who is asking, which claim, and
// what SHOULD happen. This is written from the access-control rule we
// want ("own it, or be finance/admin"), not from whatever the code
// currently does.
const POLICY = [
  { who: 'anon', claim: 1, expectedStatus: 302, note: 'not logged in at all' },
  { who: 'rsmith', claim: 1, expectedStatus: 403, note: "rsmith does not own jdoe's claim 1" },
  { who: 'jdoe', claim: 1, expectedStatus: 200, note: 'jdoe owns claim 1' },
  { who: 'rsmith', claim: 3, expectedStatus: 200, note: 'rsmith owns claim 3' },
  { who: 'jdoe', claim: 4, expectedStatus: 403, note: "jdoe does not own achen's claim 4" },
  { who: 'achen', claim: 4, expectedStatus: 200, note: 'achen (finance) may review claim 4' },
  { who: 'achen', claim: 1, expectedStatus: 200, note: "achen (finance) may also review jdoe's claim" },
  { who: 'admin', claim: 1, expectedStatus: 200, note: 'admin may review any claim' },
];

describe('horizontal access control on /claim/:id', () => {
  POLICY.forEach(function (row) {
    const testName = row.who + ' requesting claim ' + row.claim + ' -> expect ' + row.expectedStatus + ' (' + row.note + ')';

    test(testName, async () => {
      const agent = await loginAs(row.who);
      const res = await agent.get('/claim/' + row.claim);

      expect(res.status).toBe(row.expectedStatus);

      // A status-only check can be fooled by a page that returns 200 but
      // shows an error message instead of real data. So when we expect
      // success, we also check that the page really is showing that
      // claim number, not just that something came back with a 200.
      if (row.expectedStatus === 200) {
        expect(res.text).toContain('Claim ' + row.claim);
      }
    });
  });
});
