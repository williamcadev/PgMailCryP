// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest';
import * as openpgp from 'openpgp';
import { challengeValue, verifyKeyProof } from '$lib/server/auth/pgp-proof';
import { signInStatement } from '$lib/shared/pgp-proof';

const sign = async (key: openpgp.PrivateKey, text: string) => await openpgp.sign({ message: await openpgp.createMessage({ text }), signingKeys: key, detached: true }) as string;

describe('OpenPGP key proof', () => {
  it('accepts only the exact statement signed by the expected key', async () => {
    const [{ privateKey: mine }, { privateKey: other }] = await Promise.all(['me@example.test', 'me@example.test'].map((email) => openpgp.generateKey({ type: 'curve25519', userIDs: [{ email }], format: 'object' })));
    const statement = signInStatement({ origin: 'http://a.test', account: 'me@example.test', challenge: challengeValue() });
    const signature = await sign(mine, statement);
    expect(await verifyKeyProof(statement, signature, mine.toPublic())).toBe(true);
    expect(await verifyKeyProof(statement.replace('http://a.test', 'http://b.test'), signature, mine.toPublic())).toBe(false);
    expect(await verifyKeyProof(statement, await sign(other, statement), mine.toPublic())).toBe(false);
    expect(await verifyKeyProof(statement, 'not a signature', mine.toPublic())).toBe(false);
    expect(await verifyKeyProof(statement, 'x'.repeat(10_001), mine.toPublic())).toBe(false);
  });
  it('draws distinct url-safe challenges', () => {
    const values = new Set(Array.from({ length: 100 }, () => challengeValue()));
    expect(values.size).toBe(100);
    for (const value of values) expect(value).toMatch(/^[A-Za-z0-9_-]{32}$/);
  });
});
