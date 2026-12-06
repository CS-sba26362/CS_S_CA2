// tests/security/external-redirect.test.js
const request = require('supertest');
const app = require('../../server');

// [next, expected path]
// An external site should redirect to /
const MATRIX = [
  ['/claim/1', '/claim/1'],
  ['/login', '/login'],
  ['https://www.rte.ie', '/'],
];

describe('redirect policy', () => {
  test.each(MATRIX)('%s -> %s', async (url, expected) => {
    const result = await request(app)
      .get('/go')
      .query({ next: url });

    expect(result.status).toBe(302);
    expect(result.headers.location).toBe(expected);
  });
});
