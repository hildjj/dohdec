import * as packet from 'dns-packet';
import {
  DNSError,
  DNSutils,
  printableString,
  stylizeWithColor,
} from '../lib/dnsUtils.js';
import {Buf} from '../../../test/utils.js';
import {Buffer} from 'node:buffer';
import {NoFilter} from 'nofilter';
import assert from 'node:assert/strict';
import test from 'node:test';

test('makePacket', () => {
  const pkt = DNSutils.makePacket({name: 'foo'});
  const dns = packet.decode(pkt);
  assert.equal(dns.id, 0);
  assert.equal(dns.questions[0].type, 'A');
  assert.equal(dns.questions[0].name, 'foo');

  assert.throws(() => DNSutils.makePacket());
  assert.throws(() => DNSutils.makePacket({}));
});

test('makePacket - subnet', () => {
  const ecsSubnet = '1.1.1.1';
  const pkt = DNSutils.makePacket({name: 'foo', ecsSubnet});
  const dns = packet.decode(pkt);
  const [additionals] = dns.additionals;
  const [options] = additionals.options;
  assert.equal(additionals.type, 'OPT');
  assert.equal(options.type, 'CLIENT_SUBNET');
  assert.equal(options.ip, ecsSubnet.slice(0, -1).concat('0')); // 1.1.1.0
  assert.equal(options.sourcePrefixLength, 24);
});

test('makePacket - subnet & ecs = 0', () => {
  const ecsSubnet = '1.1.1.1';
  const ecs = 0;
  const pkt = DNSutils.makePacket({name: 'foo', ecsSubnet, ecs});
  const dns = packet.decode(pkt);
  const [additionals] = dns.additionals;
  const [options] = additionals.options;
  assert.equal(additionals.type, 'OPT');
  assert.equal(options.type, 'CLIENT_SUBNET');
  assert.equal(options.ip, '0.0.0.0');
  assert.equal(options.sourcePrefixLength, ecs);
});

test('makePacket - subnet & ecs = 16', () => {
  const ecsSubnet = '1.1.1.1';
  const ecs = 16;
  const pkt = DNSutils.makePacket({name: 'foo', ecsSubnet, ecs});
  const dns = packet.decode(pkt);
  const [additionals] = dns.additionals;
  const [options] = additionals.options;
  assert.equal(additionals.type, 'OPT');
  assert.equal(options.type, 'CLIENT_SUBNET');
  assert.equal(options.ip, ecsSubnet.slice(0, -3).concat('0.0')); // 1.1.0.0
  assert.equal(options.sourcePrefixLength, ecs);
});

test('makePacket - dnssec disabled', () => {
  const pkt = DNSutils.makePacket({name: 'foo'});
  const dns = packet.decode(pkt);
  assert(!dns.flag_ad);
  assert(!dns.flag_cd);
});

test('makePacket - dnssec', () => {
  const pkt = DNSutils.makePacket({name: 'foo', dnssec: true});
  const dns = packet.decode(pkt);
  assert(dns.flag_ad);
  assert(!dns.flag_cd);
});

test('makePacket - dnssec with cd=1', () => {
  const pkt = DNSutils.makePacket({name: 'foo', dnssec: true, dnssecCheckingDisabled: true});
  const dns = packet.decode(pkt);
  assert(dns.flag_ad);
  assert(dns.flag_cd);
});

test('normalizeArgs', () => {
  assert.deepEqual(DNSutils.normalizeArgs('foo', 'mx'), {
    name: 'foo',
    rrtype: 'MX',
  });
  assert.deepEqual(DNSutils.normalizeArgs('foo', {rrtype: 'mx'}, {}), {
    name: 'foo',
    rrtype: 'MX',
  });
  assert.deepEqual(DNSutils.normalizeArgs({name: 'foo', rrtype: 'mx'}, {}), {
    name: 'foo',
    rrtype: 'MX',
  });
  assert.deepEqual(DNSutils.normalizeArgs(null, {name: 'foo'}), {
    name: 'foo',
    rrtype: 'A',
  });
  assert.deepEqual(DNSutils.normalizeArgs('españa.icom.museum', undefined, {
    rrtype: 'A',
  }), {
    name: 'xn--espaa-rta.icom.museum',
    rrtype: 'A',
  });
  assert.deepEqual(DNSutils.normalizeArgs('名がドメイン.com', undefined, {
    rrtype: 'A',
  }), {
    name: 'xn--v8jxj3d1dzdz08w.com',
    rrtype: 'A',
  });
  assert.throws(() => DNSutils.normalizeArgs(false));
  assert.throws(() => DNSutils.normalizeArgs(null, false));
});

test('base64urlEncode', () => {
  assert.equal(DNSutils.base64urlEncode(Buffer.from('fbff', 'hex')), '-_8');
});

test('hexDump', () => {
  const verboseStream = new Buf({encoding: 'utf8'});
  const du = new DNSutils({verbose: 1, verboseStream});
  for (const sz of [0, 1, 4, 8, 12, 16, 24, 32]) {
    du.hexDump(1, Buffer.alloc(sz));
  }
  assert.equal(verboseStream.read(), `\
00000000
00000000  00                                                |.|
00000001
00000000  00 00 00 00                                       |....|
00000004
00000000  00 00 00 00 00 00 00 00                           |........|
00000008
00000000  00 00 00 00 00 00 00 00  00 00 00 00              |............|
0000000c
00000000  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|
00000010
00000000  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|
00000010  00 00 00 00 00 00 00 00                           |........|
00000018
00000000  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|
00000010  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|
00000020
`);
  du.verboseStream = new Buf();
  du.verboseStream.isTTY = true;
  du.hexDump(1, Buffer.from('666f6f7fa2adae'));
  const bufs = [];
  for (let b = du.verboseStream.read(); b; b = du.verboseStream.read()) {
    bufs.push(b);
  }
  assert.deepEqual(Buffer.concat(bufs), Buffer.from(
    '1b5b39306d30303030303030301b5b33396d2020333620333620333620363620' +
    '3336203636203337203636202036312033322036312036342036312036352020' +
    '2020202020207c1b5b33326d361b5b33396d1b5b33326d361b5b33396d1b5b33' +
    '326d361b5b33396d1b5b33326d661b5b33396d1b5b33326d361b5b33396d1b5b' +
    '33326d661b5b33396d1b5b33326d371b5b33396d1b5b33326d661b5b33396d1b' +
    '5b33326d611b5b33396d1b5b33326d321b5b33396d1b5b33326d611b5b33396d' +
    '1b5b33326d641b5b33396d1b5b33326d611b5b33396d1b5b33326d651b5b3339' +
    '6d7c0a1b5b39306d30303030303030651b5b33396d0a',
    'hex'
  ));
});

test('buffersToB64', () => {
  const a = {
    b: Buffer.alloc(2),
    d: [Buffer.alloc(2)],
    e: null,
  };
  a.c = a;
  const d = DNSutils.buffersToB64(a);
  assert.deepEqual(d, {
    b: 'AAA=',
    d: ['AAA='],
    e: null,
    c: '[Circular reference]',
  });
  assert.equal(Object.getOwnPropertySymbols(a).length, 0);
  assert.equal(Object.getOwnPropertySymbols(d).length, 0);
});

test('ecs', () => {
  const du = new DNSutils();
  assert(!du._verbose);
  let pkt = DNSutils.makePacket({
    name: 'ietf.org',
    ecsSubnet: 'fe80::fffb:fffc:fffd:fffe',
  });
  assert(Buffer.isBuffer(pkt));
  pkt = DNSutils.makePacket({
    name: 'ietf.org',
    ecs: 12,
  });
  assert(Buffer.isBuffer(pkt));
});

test('verbose', () => {
  const du = new DNSutils({
    verbose: false,
  });
  assert(du);
  assert.throws(() => new DNSutils({verbose: true}));
});

test('reverse', () => {
  assert.equal(DNSutils.reverse('1.2.3.4'), '4.3.2.1.in-addr.arpa.');
  assert.equal(DNSutils.reverse('::1'), '1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.');

  assert.throws(() => DNSutils.reverse('INVALID IP'));
});

test('stylizeWithColor', () => {
  const f = stylizeWithColor('foo', '___INVALID___');
  assert.equal(f, 'foo');
});

test('printableString', () => {
  const str = new NoFilter();
  printableString(str, [0xa1]);
  assert.equal(str.read().toString(), '\xa1');
});

test('DNSError', () => {
  let er = DNSError.getError({rcode: 'NXDOMAIN'});
  assert(er);
  assert.equal(er.code, 'dns.NXDOMAIN');

  er = DNSError.getError({Status: 5});
  assert(er);
  assert.equal(er.code, 'dns.REFUSED');

  er = DNSError.getError({});
  assert(!er);

  assert.throws(() => DNSError.getError(null));
  assert.throws(() => DNSError.getError(4));
});

test('abstract', async () => {
  const du = new DNSutils();
  let er = 0;
  du.on('error', () => er++);

  assert.throws(() => du._send());
  await assert.rejects(() => du._connect());
  du._recv(Buffer.alloc(0));
  assert.equal(er, 1);
});
