// Security test: can one person see another person's expense claim?
//
// This is testing OUR rule, not the code. The rule is: you can only open
// a claim if it is yours, or if you are finance/admin staff. ESLint and
// Semgrep cannot check this because they do not know whose claim is
// whose - that only exists in the seed data and in our heads. So this
// has to be a test we write by hand.
//
// Who owns what (from seed.js, do not change the seed data without
// changing the numbers below too):
//   claim 1 and claim 2 belong to jdoe   (staff)
//   claim 3             belongs to rsmith (staff)
//   claim 4             belongs to achen  (finance)
//   claim 5             belongs to admin  (admin)

const request = require('supertest');
const app = require('../../server');

// test accounts and passwords from seed.js. not real passwords, this is
// a teaching app running on localhost only.
const jdoeLogin = { username: 'jdoe', password: 'password1' };
const rsmithLogin = { username: 'rsmith', password: 'letmein' };
const achenLogin = { username: 'achen', password: 'Summer2026' };
const adminLogin = { username: 'admin', password: 'admin' };

// logs in and gives back an "agent" so the login cookie is remembered
// for the next request. if you don't use an agent, supertest forgets
// you logged in between requests.
async function login(creds) {
  const agent = request.agent(app);
  await agent.post('/login').type('form').send(creds);
  return agent;
}

test('someone who is not logged in gets redirected, not shown a claim', async () => {
  const agent = request.agent(app); // no login at all
  const res = await agent.get('/claim/1');
  expect(res.status).toBe(302); // redirect to login page
});

test('rsmith cannot open claim 1, which belongs to jdoe', async () => {
  const agent = await login(rsmithLogin);
  const res = await agent.get('/claim/1');
  expect(res.status).toBe(403);
});

test('jdoe can open claim 1, which is their own claim', async () => {
  const agent = await login(jdoeLogin);
  const res = await agent.get('/claim/1');
  expect(res.status).toBe(200);
  // a 200 status alone isn't proof - the page could be a 200 "something
  // went wrong" page. check the claim number is actually on the page.
  expect(res.text).toContain('Claim 1');
});

test('rsmith can open claim 3, which is their own claim', async () => {
  const agent = await login(rsmithLogin);
  const res = await agent.get('/claim/3');
  expect(res.status).toBe(200);
  expect(res.text).toContain('Claim 3');
});

test('jdoe cannot open claim 4, which belongs to achen', async () => {
  const agent = await login(jdoeLogin);
  const res = await agent.get('/claim/4');
  expect(res.status).toBe(403);
});

test('achen (finance) can open claim 4, their own claim', async () => {
  const agent = await login(achenLogin);
  const res = await agent.get('/claim/4');
  expect(res.status).toBe(200);
  expect(res.text).toContain('Claim 4');
});

test('achen (finance) can also open jdoe\'s claim 1, because finance review claims', async () => {
  const agent = await login(achenLogin);
  const res = await agent.get('/claim/1');
  expect(res.status).toBe(200);
  expect(res.text).toContain('Claim 1');
});

test('admin can open any claim, e.g. claim 1', async () => {
  const agent = await login(adminLogin);
  const res = await agent.get('/claim/1');
  expect(res.status).toBe(200);
  expect(res.text).toContain('Claim 1');
});

test('admin can also open claim 3 and claim 4, not just claim 1', async () => {
  const agent = await login(adminLogin);
  const res3 = await agent.get('/claim/3');
  expect(res3.status).toBe(200);
  const res4 = await agent.get('/claim/4');
  expect(res4.status).toBe(200);
});

test('rsmith (staff) cannot open claim 5, which belongs to admin', async () => {
  const agent = await login(rsmithLogin);
  const res = await agent.get('/claim/5');
  expect(res.status).toBe(403);
});

test('a claim id that does not exist gives a 404, not a crash or a 200', async () => {
  const agent = await login(jdoeLogin);
  const res = await agent.get('/claim/9999');
  expect(res.status).toBe(404);
});
