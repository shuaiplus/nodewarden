import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';

function repoFile(rel: string): string {
  return readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8');
}

test('pending email-change columns are mirrored in every schema location', () => {
  const columns = ['email_new', 'email_new_token'];
  const locations = [
    'migrations/0001_init.sql',
    'src/services/storage-schema.ts',
    'src/services/storage-user-repo.ts',
    'src/services/backup-archive.ts',
    'src/services/backup-import.ts',
  ];
  for (const file of locations) {
    const text = repoFile(file);
    for (const column of columns) {
      assert.ok(text.includes(column), `${file} is missing ${column}`);
    }
  }
  assert.match(repoFile('src/services/storage.ts'), /STORAGE_SCHEMA_VERSION = '2026-12-06-email-change'/);
  assert.match(repoFile('src/types/index.ts'), /emailNewToken/);
});
