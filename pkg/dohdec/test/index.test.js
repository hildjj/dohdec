import * as DohDec from '../lib/index.js';
import {DNSoverHTTPS} from '../lib/doh.js';
import {DNSoverTLS} from '../lib/dot.js';
import test from 'node:test';

test('index exists', t => {
  t.assert.equal(DohDec.DNSoverHTTPS, DNSoverHTTPS);
  t.assert.equal(DohDec.DNSoverTLS, DNSoverTLS);
});
