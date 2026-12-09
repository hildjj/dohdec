import {Buf, prepNock} from '../../../test/utils.js';
import {Buffer} from 'node:buffer';
import {DNSoverHTTPS} from '../lib/doh.js';
import assert from 'node:assert/strict';
import nock from 'nock';
import test from 'node:test';

prepNock(test, nock, import.meta.url);

test('dns put', async () => {
  const doh = new DNSoverHTTPS();
  const r = await doh.lookup('ietf.org', {
    json: false,
    dnssec: true,
    http2: false,
  });
  assert(r);

  r.answers.sort((a, b) => a.type.localeCompare(b.type, 'en'));
  assert.equal(r.answers[0].name, 'ietf.org');
  assert.equal(r.answers[0].type, 'A');
  assert.equal(r.answers[2].type, 'RRSIG');
});

test('dns get', async () => {
  const verboseStream = new Buf({encoding: 'utf8'});
  const doh = new DNSoverHTTPS({
    preferPost: false,
    verbose: 1,
    verboseStream,
    http2: false,
  });
  const r = await doh.lookup('ietf.org', {
    json: false,
    rrtype: 'AAAA',
  });
  assert(r);
  assert.equal(r.answers[0].name, 'ietf.org');
  assert(r.answers[0].type, 'AAAA');

  const vres = verboseStream.read();
  assert.equal(typeof vres, 'string');
  assert(vres.length > 0);
  await doh.close();
});

test('json get', async () => {
  const doh = new DNSoverHTTPS({http2: false});
  let r = await doh.lookup('datatracker.ietf.org', {dnssec: true});
  assert(r);
  r.Answer.sort((a, b) => a.type - b.type);
  assert.equal(r.Answer[0].name, 'datatracker.ietf.org');
  assert.equal(r.Answer[0].type, 1);
  assert.equal(r.Answer[2].type, 46);

  r = await doh.lookup('ietf.org', 'MX');
  assert(r);
  assert.equal(r.Answer[0].name, 'ietf.org');
  assert.equal(r.Answer[0].type, 15);
});

test('no decode', async () => {
  const doh = new DNSoverHTTPS({http2: false});
  let r = await doh.lookup('ietf.org', {
    json: false,
    decode: false,
  });
  assert(Buffer.isBuffer(r));

  const dohGoog = new DNSoverHTTPS({
    url: 'https://dns.google.com/resolve',
    http2: false,
  });
  r = await dohGoog.lookup('ietf.org', {
    json: true,
    decode: false,
  });
  assert.equal(typeof r, 'string');
});

test('getJSON', async () => {
  const verboseStream = new Buf();
  const doh = new DNSoverHTTPS({verbose: 1, verboseStream, http2: false});
  const r = await doh.getJSON({name: 'ietf.org'});
  assert.equal(typeof r, 'object');
});

test('DNSSEC with cd=1', async () => {
  const doh = new DNSoverHTTPS({
    preferPost: false,
    verbose: 1,
    http2: false,
  });
  const r = await doh.lookup('ietf.org', {rrtype: 'MX', dnssec: true, dnssecCheckingDisabled: true});
  assert(r);
  assert(r.CD);
});

test('close', {plan: 1}, t => {
  const doh = new DNSoverHTTPS();

  // This is a no-op, but let's cover it in case it stops being one.
  doh.close();
  t.assert.ok(true);
});

test('checkServerIdentity', () => {
  const verboseStream = new Buf({encoding: 'utf8'});
  const doh = new DNSoverHTTPS({verbose: 3, verboseStream});
  const checkServerIdentity = doh._checkServerIdentity.bind(doh);
  assert.equal(typeof checkServerIdentity, 'function');
  assert(checkServerIdentity('localhost', {}) instanceof Error);
  const vstr = verboseStream.read().toString();
  assert.match(vstr, /CERTIFICATE/);
});

test('doh AbortSignal', async () => {
  const doh = new DNSoverHTTPS({signal: AbortSignal.abort()});
  await assert.rejects(() => doh.lookup('ietf.org'));
  doh.opts.signal = AbortSignal.timeout(0);

  // Ensure the timeout fires before real fetch actually starts.
  doh.opts.customFetch = (...args) => new Promise((resolve, reject) => {
    setTimeout(() => fetch(...args).then(resolve, reject), 0);
  });

  await assert.rejects(() => doh.lookup('ietf.org'));
  doh.timeout = 0;
  await assert.rejects(() => doh.lookup('ietf.org'));
  doh.opts.signal = null;
  await assert.rejects(() => doh.lookup('ietf.org'));
});
