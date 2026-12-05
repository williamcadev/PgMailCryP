// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildInstallArgs, nextSteps } from './wizard.mjs';

const base = { domain: 'example.org', state: '/srv/pgmailcryp/state', web: 'tor', registration: 'open', quotaMb: 2048 };

test('Tor and VPS answers become the installer flags', () => {
  const args = buildInstallArgs({ ...base, smtp: { mode: 'vps', vps: { publicIPv4: '192.0.2.1', publicInterface: 'ens3', vpsPublicKey: 'K'.repeat(43) + '=' } }, sshPort: 2222 });
  assert.deepEqual(args, ['--domain', 'example.org', '--state', '/srv/pgmailcryp/state', '--web-access', 'tor', '--smtp-mode', 'vps', '--vps-ip', '192.0.2.1', '--vps-interface', 'ens3', '--vps-public-key', 'K'.repeat(43) + '=', '--vps-ssh-port', '2222', '--registration', 'open', '--mailbox-quota-mb', '2048']);
});

test('VPN access needs valid networks, and bad answers stop before anything runs', () => {
  assert.deepEqual(buildInstallArgs({ ...base, web: 'vpn', cidrs: ['10.8.0.0/24'], smtp: { mode: 'local' } }).slice(4, 7), ['--vpn-cidrs', '10.8.0.0/24', '--https']);
  assert.throws(() => buildInstallArgs({ ...base, web: 'vpn', cidrs: ['nope'], smtp: { mode: 'local' } }), /VPN/);
  assert.throws(() => buildInstallArgs({ ...base, domain: 'not a domain', smtp: { mode: 'local' } }), /Domaine|domaine/);
  assert.throws(() => buildInstallArgs({ ...base, quotaMb: -1, smtp: { mode: 'local' } }), /Quota/);
});

test('next steps follow the choices', () => {
  const vps = nextSteps({ ...base, smtp: { mode: 'vps' } }, '/src').join('\n');
  assert.match(vps, /vps-update\.mjs/); assert.match(vps, /dns\.mjs plan/); assert.match(vps, /tor-access\.mjs add/);
  const local = nextSteps({ ...base, web: 'vpn', smtp: { mode: 'local' } }, '/src').join('\n');
  assert.doesNotMatch(local, /dns\.mjs|vps-update|tor-access/);
});
