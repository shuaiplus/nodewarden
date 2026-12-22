import assert from 'node:assert/strict';
import { createHash, pbkdf2Sync, randomUUID } from 'node:crypto';
import test from 'node:test';
import { argon2id } from '@noble/hashes/argon2.js';
import { decryptPasswordProtectedExport } from '../webapp/src/lib/bitwarden-password-export';
import { decryptStr, hkdfExpand } from '../webapp/src/lib/crypto';
import { buildPasswordProtectedBitwardenJsonString } from '../webapp/src/lib/export-formats';
import { t } from '../webapp/src/lib/i18n';

const vault = { encrypted: false, folders: [], items: [{ type: 1, name: 'Interop' }] };
const argon = { kdfType: 1, kdfIterations: 2, kdfMemory: 16, kdfParallelism: 4 };
const pbkdf = { kdfType: 0, kdfIterations: 100_000, kdfMemory: null, kdfParallelism: null };

// Synthetic fixtures produced with @bitwarden/sdk-internal 0.2.0-main.1378 (PureCrypto)
// and NodeWarden 1.8.2. Both use the same public test input, including outer spaces.
const sdkFile = {
  encrypted: true,
  passwordProtected: true,
  ...argon,
  salt: 'iqd2PAGinE/f680PY9O4YQ==',
  encKeyValidation_DO_NOT_EDIT: '2.FwyAbKRN3Y27QqbqImBRSQ==|qEpd9lWd+xi5ndVRuZihSQrrmPtQT/k7tzFp30m14qwuh0RCEvDbRmeW9ABfdxSG|QNtgRXyVr/tEgvWf346dfVb9uDhszdAcznSlp9i8LME=',
  data: '2.3c0rONCzkXyXsyJWxl8xaw==|drSNyaemMVMcc810VTbecX+/q4BoUHAJ5SwUHHrg3GrURheWpiOdDlj83R6XzVCvJbBe3rZJGbN3gGESicSUdJ7JexC+NhKNIWB9N0NU1n0=|P8L19YhKLgY1wnPUNfDFUTAVWDSOuMOR599trOahCbQ=',
} as const;
const testInput = ` ${sdkFile.salt} 测试 `;
const legacyFile = {
  ...sdkFile,
  salt: 'pcNfudDTdUcwiatTDO9OYg==',
  encKeyValidation_DO_NOT_EDIT: '2.vE2Ic1fofp2NSlXYCFIl9w==|EIfBsT41kxxJehETpKphfcTFDxVU/pR0rPxseIIgsyIFlraeizwf4te9FAh51Om2|fZDnj8Qyt2zxecCzwT2f/vqgNyjGx3u+lLdj5uwuIsM=',
  data: '2.Lbum0lV9JKUjCcFxX2OZ9A==|rf6K7r3YDm2co5Xby4AxmQEovIrz6AcSaipzFjkfs/3f12EGqHwMGuYhTcCUIrNf/nC6HNsoQ1+o8c6EE46Q9mgMm71qWD/mFOKWo001pG8=|qRfBQfUkvL/lYCORXO/wTcJF3KyJwJ4ajWMB0KZLzlo=',
};

test('imports an Argon2id file generated with the Bitwarden SDK', async () => {
  assert.deepEqual(await decryptPasswordProtectedExport(sdkFile, testInput), vault);
});

test('imports older NodeWarden files with a raw salt and trimmed input', async () => {
  assert.deepEqual(await decryptPasswordProtectedExport(legacyFile, testInput), vault);
});

test('can still open PBKDF2 exports made when NodeWarden trimmed the file password', async () => {
  const file = await buildPasswordProtectedBitwardenJsonString({
    plaintextJson: JSON.stringify(vault),
    password: testInput.trim(),
    kdf: pbkdf,
  });
  assert.deepEqual(await decryptPasswordProtectedExport(JSON.parse(file), testInput), vault);
});

test('a wrong password cannot pass either Argon2id validation', async () => {
  await assert.rejects(decryptPasswordProtectedExport(sdkFile, testInput.trim()), {
    message: t('txt_invalid_file_password'),
  });
});

test('a damaged payload fails after successful password validation', async () => {
  await assert.rejects(decryptPasswordProtectedExport({ ...sdkFile, data: legacyFile.data }, testInput), {
    message: t('txt_import_decrypt_failed'),
  });
});

test('rejects invalid KDF metadata and missing authentication before deriving a key', async () => {
  await assert.rejects(decryptPasswordProtectedExport({ ...sdkFile, kdfParallelism: 0 }, testInput), {
    message: t('txt_invalid_argon2id_params'),
  });
  await assert.rejects(decryptPasswordProtectedExport({ ...sdkFile, encKeyValidation_DO_NOT_EDIT: '' }, testInput), {
    message: t('txt_import_invalid_password_protected_file'),
  });
  await assert.rejects(decryptPasswordProtectedExport({ ...sdkFile, data: sdkFile.data.replace(/^2\./, '0.') }, testInput), {
    message: t('txt_import_invalid_password_protected_file'),
  });
});

for (const kdf of [argon, pbkdf]) {
  const name = kdf.kdfType === 1 ? 'Argon2id' : 'PBKDF2';
  test(`new ${name} exports use Bitwarden salt handling and preserve password whitespace`, async () => {
    const password = ` ${randomUUID()} 测试 `;
    const plaintextJson = JSON.stringify(vault);
    const file = JSON.parse(await buildPasswordProtectedBitwardenJsonString({ plaintextJson, password, kdf }));
    assert.equal(file.kdfType, kdf.kdfType);
    assert.equal(file.kdfIterations, kdf.kdfIterations);

    // Check the standard derivation directly so the legacy reader cannot mask a writer regression.
    const material = kdf.kdfType === 1
      ? argon2id(Buffer.from(password), createHash('sha256').update(file.salt).digest(), {
          t: file.kdfIterations, m: file.kdfMemory * 1024, p: file.kdfParallelism, dkLen: 32,
        })
      : pbkdf2Sync(password, file.salt, file.kdfIterations, 32, 'sha256');
    const enc = await hkdfExpand(material, 'enc', 32);
    const mac = await hkdfExpand(material, 'mac', 32);
    assert.ok(await decryptStr(file.encKeyValidation_DO_NOT_EDIT, enc, mac));
    assert.equal(await decryptStr(file.data, enc, mac), plaintextJson);
    assert.deepEqual(await decryptPasswordProtectedExport(file, password), vault);
  });
}
