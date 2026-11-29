// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { webAccessPolicy } from '../../apps/server/src/web-access.mjs';

test('VPN policy validates private peer ranges and handles dual stack without proxy headers', () => {
  const permits = webAccessPolicy({ mode: 'vpn-only', cidrs: ['10.253.25.0/24', 'fd42:1234::/64'] }, true);
  for (const address of ['10.253.25.2', '::ffff:10.253.25.2', '::ffff:afd:1902', 'fd42:1234::2']) assert.equal(permits(address), true, address);
  for (const address of [undefined, '', '127.0.0.1', '::1', '10.253.26.2', 'fd42:5678::2', '203.0.113.2']) assert.equal(permits(address), false, address);
  assert.equal(webAccessPolicy({ mode: 'vpn-only', cidrs: [] }, true)('10.253.25.2'), false);
  assert.equal(webAccessPolicy(undefined, false), undefined);
  for (const cidrs of [['0.0.0.0/0'], ['10.0.0.1/1'], ['172.16.1.1/8'], ['192.168.1.0/8'], ['127.0.0.0/8'], ['::/0'], ['fc00::/6'], ['203.0.113.1/32'], ['10.1.2.3'], ['10.1.2.3/33'], [null]]) {
    assert.throws(() => webAccessPolicy({ mode: 'vpn-only', cidrs }, true), /VPN/);
  }
  for (const access of [null, {}, { mode: 'public', cidrs: [] }, { mode: 'vpn-only', cidrs: '' }]) assert.throws(() => webAccessPolicy(access, true), /VPN/);
  assert.throws(() => webAccessPolicy({ mode: 'vpn-only', cidrs: [] }, false), /HTTPS/);
});
