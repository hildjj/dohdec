import {Agent} from '../lib/agent.js';
import assert from 'node:assert/strict';
import test from 'node:test';

test('agent', () => {
  assert.equal(typeof Agent, 'function');

  const a = new Agent({
    closed: false,
  });
  assert.equal(typeof a, 'object');
});

test('fetch', async () => {
  const res = await fetch('https://self-signed.badssl.com/', {
    dispatcher: new Agent({
      connect: {
        rejectUnauthorized: false,
      },
    }),
  });
  assert(res);
  assert(res.ok);
});
