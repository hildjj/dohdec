import {createServer, plainConnect} from 'mock-dns-server';
import {Buffer} from 'node:buffer';
import {DNS} from '../../../test/zones.js';
import {DNSoverTLS} from '../lib/dot.js';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';

let mockServer = null;

test.before(async () => {
  mockServer = await createServer({zones: DNS});
});

test.after(() => new Promise((resolve, reject) => {
  mockServer.close(er => {
    mockServer = null;
    if (er) {
      reject(er);
    } else {
      resolve(true);
    }
  });
}));

function create(cliOpts, duplexOpts) {
  const socket = plainConnect({
    port: mockServer.port,
    ...duplexOpts,
  });
  return new DNSoverTLS({
    socket,
    ca: mockServer.ca,
    host: 'localhost',
    ...cliOpts,
  });
}

test('lookup', async () => {
  const dot = create();
  const res = await dot.lookup('ietf.org');
  const [{name, type, data}] = res.answers;
  assert.equal(name, 'ietf.org');
  assert.equal(type, 'A');
  assert.equal(data, '104.16.44.99');
  const srv = await dot.lookup('_xmpp-server._tcp.jabber.org', 'srv');
  assert.deepEqual(srv.answers[0].data, {
    port: 5269,
    priority: 30,
    target: 'hermes2.jabber.org',
    weight: 30,
  });
  const buf = await dot.lookup('ietf.org', {decode: false});
  assert(Buffer.isBuffer(buf));
  assert.equal(buf.length, 468, 'Check padding');
  await dot.close();
});

test('close with in-flight requests', async () => {
  const dot = create();
  // eslint-disable-next-line no-empty-function
  dot._data = () => {}; // Ignore any data received
  dot.on('send', buf => {
    // Close after the request has been written, but hopefully
    // before the response
    if (buf.length > 2) {
      dot.close();
    }
  });
  await assert.rejects(dot.lookup('ietf.org'));
});

test('immediate close', async () => {
  const dot = create();
  dot.on('error', e => {
    assert.fail(`Should not get error: ${e.message}`);
  });
  assert.equal(dot.socket, undefined);
  await dot.close();
  assert.equal(dot.socket, undefined);

  // Clean up for shutdown
  dot.opts.socket.end();
});

test('hash fail', async () => {
  const buf = Buffer.from('foo');
  assert.throws(() => DNSoverTLS.hashCert(buf, 'badAlg'));
  assert.throws(() => DNSoverTLS.hashCert('badCert'));
  assert.equal(
    DNSoverTLS.hashCert(buf),
    '2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae'
  );

  const dot = create({
    hash: 'WRONG',
  });
  await assert.rejects(() => dot.lookup('ietf.org'));
});

test('bad cert', async () => {
  const dot = create({
    host: 'untrusted-root.badssl.com',
  });
  await assert.rejects(() => dot.lookup('ietf.org'), {code: 'ERR_TLS_CERT_ALTNAME_INVALID'});
});

test('pin cert', async () => {
  if (!crypto.X509Certificate) {
    // X509Certificate added in node 15.6.0
    return;
  }
  const dot = create({
    host: 'untrusted-root.badssl.com',
    hash: DNSoverTLS.hashCert(
      new crypto.X509Certificate(mockServer.cert)
    ),
  });
  const res = await dot.lookup('ietf.org');
  assert.equal(res.rcode, 'NOERROR');
});

test('chunked reads', async () => {
  const dot = create();
  const resp = await dot.lookup('chunky.example', {id: 123});
  assert.equal(resp.id, 123);
  assert.equal(resp.rcode, 'NOERROR');
});

test('bad id', async () => {
  const dot = create();
  let er = 0;
  dot.on('error', () => er++);
  await assert.rejects(dot.lookup('badid.example'));
  assert.equal(er, 1);
});
