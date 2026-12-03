// SPDX-License-Identifier: Apache-2.0
import * as openpgp from 'openpgp';

/** True only for a valid detached signature over exactly this text, made by
 * this key (primary or signing subkey). Any parse error is a plain refusal. */
export async function verifyKeyProof(statement: string, signatureArmored: string, publicKey: openpgp.PublicKey): Promise<boolean> {
  if (typeof signatureArmored !== 'string' || signatureArmored.length > 10_000) return false;
  try {
    const signature = await openpgp.readSignature({ armoredSignature: signatureArmored });
    const message = await openpgp.createMessage({ text: statement });
    const { signatures } = await openpgp.verify({ message, signature, verificationKeys: publicKey, expectSigned: true });
    return signatures.length > 0;
  } catch {
    return false;
  }
}

/** Random, URL-safe challenge value. */
export function challengeValue(bytes = 24): string {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(bytes)))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
