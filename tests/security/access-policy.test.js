// tests/security/access-policy.test.js
const request = require('supertest');
const app = require('../../server');      // the exported app, not a running server

const USERS = {                           // seeded test accounts, never real credentials
  staff_a: { username: 'jdoe', password: 'password1' },
  staff_b: { username: 'rsmith', password: 'letmein' },
};

// [who, method, path, expected status], written from your access-control
// POLICY, not read off the code. Record 1 belongs to staff_a.
const MATRIX = [
  ['anon',    'get', '/records/1', 302],
  ['staff_b', 'get', '/records/1', 403],
  ['staff_a', 'get', '/records/1', 200],
];

async function agentFor(who) {
  const agent = request.agent(app);       // keeps cookies between requests
  if (who !== 'anon') {
    await agent.post('/login').type('form').send(USERS[who]);
  }
  return agent;
}

describe('access-control policy', () => {
  test.each(MATRIX)('%s %s %s -> %i', async (who, method, path, expected) => {
    const agent = await agentFor(who);
    const res = await agent[method](path);
    expect(res.status).toBe(expected);
  });
});