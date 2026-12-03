// SPDX-License-Identifier: Apache-2.0
import { BlockList, isIP } from 'node:net';

// These are WireGuard peer addresses, not proxy headers or the VPS public IP.
// Accept only private subnets so a typo cannot whitelist the public Internet.
export function webAccessPolicy(access, tls) {
  if (access === undefined) return undefined; // Existing local test installations.
  if (access?.mode === 'tor-only') {
    if (tls) throw new Error('Tor web access uses its onion address without HTTPS');
    // Tor reaches the separate Unix socket. No TCP peer can open the webmail.
    return () => false;
  }
  if (!access || access.mode !== 'vpn-only' || !Array.isArray(access.cidrs) || access.cidrs.length > 64) throw new Error('Invalid VPN web access policy');
  if (!tls) throw new Error('VPN web access requires HTTPS');
  const privateRanges = new BlockList();
  privateRanges.addSubnet('10.0.0.0', 8, 'ipv4');
  privateRanges.addSubnet('172.16.0.0', 12, 'ipv4');
  privateRanges.addSubnet('192.168.0.0', 16, 'ipv4');
  privateRanges.addSubnet('fc00::', 7, 'ipv6');
  const allowed = new BlockList();
  for (const cidr of access.cidrs) {
    if (typeof cidr !== 'string') throw new Error('Invalid VPN CIDR');
    const match = /^([^/]+)\/(\d{1,3})$/.exec(cidr);
    const family = match && isIP(match[1]);
    const prefix = match ? Number(match[2]) : -1;
    const type = family === 4 ? 'ipv4' : 'ipv6';
    const minimum = family === 6 ? 7 : match?.[1].startsWith('10.') ? 8 : match?.[1].startsWith('172.') ? 12 : 16;
    if (!family || prefix < minimum || prefix > (family === 4 ? 32 : 128) || !privateRanges.check(match[1], type)) throw new Error('VPN CIDR must be a private subnet');
    allowed.addSubnet(match[1], prefix, type);
  }
  return (address) => {
    const family = isIP(address ?? '');
    return Boolean(family && allowed.check(address, family === 4 ? 'ipv4' : 'ipv6'));
  };
}
