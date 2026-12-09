import {DNSoverUDP} from '../lib/udp.js';
import assert from 'node:assert/strict';
import {hasIPv6} from './utils.js';
import test from 'node:test';

test('udp4', async () => {
  const udp = new DNSoverUDP();
  udp.on('error', er => assert.fail(String(er)));
  const pkt = await udp.lookup('ietf.org', 'MX');
  assert(pkt?.answers);
  assert(pkt.answers.length > 0);
  for (const a of pkt.answers) {
    assert.equal(a.type, 'MX');
  }
  assert(await udp.lookup('ietf.org', 'AAAA'));
  await udp.close();
});

test('udp6', async () => {
  if (!await hasIPv6()) {
    assert(1);
    return;
  }
  const udp = new DNSoverUDP({host: '2606:4700:4700::1111'});
  udp.on('error', er => assert.fail(String(er)));
  const pkt = await udp.lookup('ietf.org', 'MX');
  assert(pkt?.answers);
  assert(pkt.answers.length > 0);
  for (const a of pkt.answers) {
    assert.equal(a.type, 'MX');
  }
  assert(await udp.lookup('ietf.org', 'AAAA'));
  await udp.close();
});

test('udp errors', async () => {
  const badHost = new DNSoverUDP({host: 'foo'});
  await assert.rejects(() => badHost.lookup('ietf.org'));
  await badHost.close();
  const badPort = new DNSoverUDP({host: '::1', port: -1});
  await assert.rejects(() => badPort.lookup('ietf.org'));
});

test('udp AbortController', async () => {
  const aco = new AbortController();
  const ac = new AbortController();
  const udp = new DNSoverUDP({host: '127.0.0.1', signal: aco.signal});

  const p = udp.lookup({name: 'ietf.org', signal: ac.signal});
  setTimeout(() => {
    ac.abort();
  }, 50);
  await assert.rejects(() => p);

  await assert.rejects(() => udp.lookup({name: 'ietf.org', signal: AbortSignal.abort()}));

  // Shutdown is proof this worked.
  aco.abort();
});

test('udp timeout', async () => {
  const udp = new DNSoverUDP({host: '127.0.0.1', timeout: -1});
  await assert.rejects(() => udp.lookup({name: 'ietf.org'}));
  udp.timeout = 100;
  await assert.rejects(() => udp.lookup({name: 'ietf.org'}));
  await assert.rejects(() => udp.lookup({name: 'ietf.org', signal: AbortSignal.abort()}));
  udp.close();
});
