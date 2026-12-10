import type { Cipher } from '@/lib/types';

const PWNED_PASSWORDS_RANGE_URL = 'https://api.pwnedpasswords.com/range/';
const MAX_CONCURRENT_BREACH_CHECKS = 5;
const COMMON_PASSWORDS = new Set([
  'password', 'password1', '123456', '12345678', '123456789', 'qwerty', 'abc123', 'letmein', 'welcome', 'iloveyou', 'admin', 'changeme',
]);

export interface PasswordBreachResult {
  count: number | null;
  available: boolean;
}

export interface PasswordSecurityItem {
  twoFactor?: "unsupported" | "missingTotp";
  passkey?: "passwordless" | "mfa";
  cipherId: string;
  exposedCount: number | null;
  reusedCount: number;
  weak: boolean;
}

export interface PasswordSecurityReport {
  eligibleCount: number;
  checkedCount: number;
  exposedCount: number;
  reusedCount: number;
  twoFactorCount: number;
  passkeyCount: number;
  weakCount: number;
  unavailableCount: number;
  items: PasswordSecurityItem[];
}

type Candidate = {
  cipherId: string;
  name: string;
  hash: string;
  weak: boolean;
};

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (value) => value.toString(16).padStart(2, '0')).join('').toUpperCase();
}

function isAbortError(error: unknown): boolean {
  return !!error && typeof error === 'object' && 'name' in error && (error as { name?: string }).name === 'AbortError';
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    const error = new Error('The operation was aborted.');
    error.name = 'AbortError';
    throw error;
  }
}

export async function sha1Password(password: string): Promise<string> {
  const input = new TextEncoder().encode(password);
  return bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-1', input)));
}

function parseRangeResponse(text: string, suffix: string): number {
  for (const line of text.split(/\r?\n/)) {
    const separator = line.indexOf(':');
    if (separator !== 35) continue;
    if (line.slice(0, separator).toUpperCase() !== suffix) continue;
    const count = Number.parseInt(line.slice(separator + 1), 10);
    return Number.isSafeInteger(count) && count > 0 ? count : 0;
  }
  return 0;
}

export async function checkPasswordHashLeaked(
  hash: string,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<number> {
  if (!/^[A-F0-9]{40}$/.test(hash)) throw new Error('Password hash is invalid.');
  throwIfAborted(signal);
  const controller = new AbortController();
  const timeout = globalThis.setTimeout(() => controller.abort(), 12_000);
  const onExternalAbort = () => controller.abort();
  signal?.addEventListener('abort', onExternalAbort, { once: true });
  if (signal?.aborted) controller.abort();
  try {
    const response = await fetchImpl(`${PWNED_PASSWORDS_RANGE_URL}${hash.slice(0, 5)}`, {
      method: 'GET',
      mode: 'cors',
      credentials: 'omit',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
      headers: { 'Add-Padding': 'true' },
      signal: controller.signal,
    });
    if (!response.ok) throw new Error(`Pwned Passwords returned ${response.status}.`);
    return parseRangeResponse(await response.text(), hash.slice(5));
  } catch (error) {
    // External cancel (leave page / re-scan) must stay distinguishable from timeout/network failures.
    if (signal?.aborted) {
      const abortError = new Error('The operation was aborted.');
      abortError.name = 'AbortError';
      throw abortError;
    }
    if (isAbortError(error)) throw new Error('Pwned Passwords request timed out.');
    throw error;
  } finally {
    globalThis.clearTimeout(timeout);
    signal?.removeEventListener('abort', onExternalAbort);
  }
}

export async function checkPasswordLeaked(
  password: string,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<PasswordBreachResult> {
  if (!password) return { count: 0, available: true };
  try {
    return { count: await checkPasswordHashLeaked(await sha1Password(password), fetchImpl, signal), available: true };
  } catch (error) {
    if (isAbortError(error) || signal?.aborted) throw error;
    return { count: null, available: false };
  }
}

function hasSimpleSequence(value: string): boolean {
  const normalized = value.toLowerCase();
  return ['0123456789', '9876543210', 'abcdefghijklmnopqrstuvwxyz', 'zyxwvutsrqponmlkjihgfedcba', 'qwertyuiop', 'poiuytrewq']
    .some((sequence) => sequence.includes(normalized) || normalized.includes(sequence.slice(0, 5)));
}

export function isWeakPassword(password: string, username: string = ''): boolean {
  const normalized = password.toLowerCase();
  const compactUsername = username.split('@')[0]?.trim().toLowerCase() || '';
  if (COMMON_PASSWORDS.has(normalized) || password.length < 10) return true;
  if (/^(.)\1+$/.test(password) || hasSimpleSequence(password)) return true;
  if (compactUsername.length >= 3 && normalized.includes(compactUsername)) return true;
  const classes = [/[a-z]/.test(password), /[A-Z]/.test(password), /\d/.test(password), /[^A-Za-z0-9]/.test(password)].filter(Boolean).length;
  return password.length < 14 && classes < 3;
}

function isEligibleCipher(cipher: Cipher): boolean {
  return Number(cipher.type) === 1 && !cipher.deletedDate && !(cipher as { deletedAt?: string | null }).deletedAt;
}

async function mapWithConcurrency<T, R>(
  values: T[],
  limit: number,
  worker: (value: T) => Promise<R>,
  signal?: AbortSignal,
): Promise<R[]> {
  const results = new Array<R>(values.length);
  let nextIndex = 0;
  const run = async () => {
    while (true) {
      throwIfAborted(signal);
      const index = nextIndex;
      nextIndex += 1;
      if (index >= values.length) return;
      results[index] = await worker(values[index]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, values.length) }, run));
  return results;
}

export async function inspectVaultPasswordSecurity(
  ciphers: Cipher[],
  onProgress?: (checked: number, total: number) => void,
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<PasswordSecurityReport> {
  throwIfAborted(signal);
  const logins = ciphers.filter(isEligibleCipher);
  const [{ default: twoFactorDirectory }, { default: passkeyDirectory }] = await Promise.all([
    import('../data/2fa-directory.json'),
    import('../data/passkeys-directory.json'),
  ]);
  const eligible = logins.filter((cipher) => cipher.login?.decPassword);
  const candidates: Candidate[] = await Promise.all(eligible.map(async (cipher) => {
    throwIfAborted(signal);
    const password = String(cipher.login?.decPassword || '');
    const username = String(cipher.login?.decUsername || '');
    return {
      cipherId: cipher.id,
      name: String(cipher.decName || cipher.name || ''),
      hash: await sha1Password(password),
      weak: isWeakPassword(password, username),
    };
  }));
  const candidatesByHash = new Map<string, Candidate[]>();
  for (const candidate of candidates) {
    const group = candidatesByHash.get(candidate.hash) || [];
    group.push(candidate);
    candidatesByHash.set(candidate.hash, group);
  }

  const exposureByHash = new Map<string, PasswordBreachResult>();
  let checked = 0;
  await mapWithConcurrency([...candidatesByHash.keys()], MAX_CONCURRENT_BREACH_CHECKS, async (hash) => {
    throwIfAborted(signal);
    let result: PasswordBreachResult;
    try {
      result = { count: await checkPasswordHashLeaked(hash, fetchImpl, signal), available: true };
    } catch (error) {
      if (isAbortError(error) || signal?.aborted) throw error;
      result = { count: null, available: false };
    }
    exposureByHash.set(hash, result);
    checked += candidatesByHash.get(hash)?.length || 0;
    onProgress?.(Math.min(checked, candidates.length), candidates.length);
    return result;
  }, signal);

  throwIfAborted(signal);

  const byId = new Map(candidates.map((candidate) => [candidate.cipherId, candidate]));
  const items: PasswordSecurityItem[] = [];
  for (const cipher of logins) {
    const candidate = byId.get(cipher.id);
    const item: PasswordSecurityItem = {
      cipherId: cipher.id,
      exposedCount: candidate ? exposureByHash.get(candidate.hash)?.count ?? null : 0,
      reusedCount: candidate ? candidatesByHash.get(candidate.hash)!.length : 0,
      weak: candidate?.weak ?? false,
    };
    const uri = cipher.login?.uris?.[0]?.decUri;
    if (uri && URL.canParse(uri)) {
      const host = new URL(uri).hostname;
      const supports = (twoFactorDirectory as Record<string, boolean>)[host];
      if (supports === false) item.twoFactor = 'unsupported';
      if (supports === true && !cipher.login?.decTotp) item.twoFactor = 'missingTotp';
      const mode = (passkeyDirectory as Record<string, string>)[host];
      if (mode === 'passwordless' || mode === 'mfa') item.passkey = mode;
    }
    if (item.exposedCount !== 0 || item.reusedCount > 1 || item.weak || item.twoFactor || item.passkey) items.push(item);
  }
  items    .sort((a, b) => (Number(b.exposedCount || 0) - Number(a.exposedCount || 0)) || (b.reusedCount - a.reusedCount) || Number(b.weak) - Number(a.weak) || a.cipherId.localeCompare(b.cipherId));

  return {
    twoFactorCount: items.filter((item) => item.twoFactor).length,
    passkeyCount: items.filter((item) => item.passkey).length,
    eligibleCount: candidates.length,
    checkedCount: checked,
    exposedCount: candidates.filter((candidate) => (exposureByHash.get(candidate.hash)?.count || 0) > 0).length,
    reusedCount: candidates.filter((candidate) => (candidatesByHash.get(candidate.hash)?.length || 0) > 1).length,
    weakCount: candidates.filter((candidate) => candidate.weak).length,
    unavailableCount: candidates.filter((candidate) => exposureByHash.get(candidate.hash)?.count === null).length,
    items,
  };
}

export type PasswordSecurityFilter = 'exposed' | 'reused' | 'weak' | 'twoFactor' | 'passkey' | 'all';

export function filterPasswordSecurityItems(report: PasswordSecurityReport | null, filter: PasswordSecurityFilter): PasswordSecurityItem[] {
  if (!report || filter === 'all') return report?.items || [];
  if (filter === 'exposed') return report.items.filter((item) => (item.exposedCount || 0) > 0);
  if (filter === 'reused') return report.items.filter((item) => item.reusedCount > 1);
  return report.items.filter((item) => item[filter]);
}
