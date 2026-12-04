// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SqliteDatabase } from '../src/sqlite.mjs';
import { dropPasswordCredentials } from '../src/platform.mjs';

test('bundled startup deletes stored passwords and overwrites their bytes', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'pgm-pw-'));
  try {
    const path = join(dir, 'mail.sqlite');
    const db = new SqliteDatabase(path);
    db.sqlite.exec('CREATE TABLE account (id TEXT PRIMARY KEY, user_id TEXT, provider_id TEXT, password TEXT)');
    const secret = 'scrypt$OLD-PASSWORD-HASH-' + 'x'.repeat(200);
    db.sqlite.prepare('INSERT INTO account VALUES (?, ?, ?, ?)').run('a1', 'u1', 'credential', secret);
    db.sqlite.prepare('INSERT INTO account VALUES (?, ?, ?, ?)').run('a2', 'u1', 'passkey-like', null);
    db.sqlite.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    assert.ok((await readFile(path)).includes(secret));
    assert.equal(dropPasswordCredentials(db), 1);
    assert.deepEqual(db.sqlite.prepare('SELECT id FROM account').all().map((row) => row.id), ['a2']);
    assert.equal(dropPasswordCredentials(db), 0);
    db.sqlite.close();
    for (const file of ['mail.sqlite', 'mail.sqlite-wal']) {
      const bytes = await readFile(join(dir, file)).catch(() => Buffer.alloc(0));
      assert.ok(!bytes.includes('OLD-PASSWORD-HASH'), `${file} still holds the hash`);
    }
  } finally { await rm(dir, { recursive: true, force: true }); }
});
