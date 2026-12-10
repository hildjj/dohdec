import {DNSoverTCP} from '../lib/tcp.js';
import assert from 'node:assert/strict';
import test from 'node:test';

test('tcp', async () => {
  const tcp = new DNSoverTCP();
  tcp.on('error', er => assert.fail(String(er)));
  const pkt = await tcp.lookup('ietf.org', 'MX');
  assert(pkt?.answers);
  assert(pkt.answers.length > 0);
  for (const a of pkt.answers) {
    assert.equal(a.type, 'MX');
  }
  assert(await tcp.lookup('ietf.org', 'AAAA'));
  await tcp.close();
});
