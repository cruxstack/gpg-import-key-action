// Throwaway GnuPG homes and keys for tests.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/** Short base path: agent sockets live in the home and Unix socket paths are limited. */
const BASE = process.platform === 'darwin' ? '/tmp' : tmpdir();

export function tempDir(prefix: string): string {
  return mkdtempSync(join(BASE, prefix));
}

export function gpgIn(home: string, args: readonly string[], input?: string): string {
  return execFileSync('gpg', ['--batch', '--no-tty', ...args], {
    env: { ...process.env, GNUPGHOME: home, LC_ALL: 'C' },
    ...(input === undefined ? {} : { input }),
    encoding: 'utf8',
    stdio: ['pipe', 'pipe', 'pipe'],
  });
}

export function killAgent(home: string): void {
  try {
    execFileSync('gpgconf', ['--kill', 'gpg-agent'], { env: { ...process.env, GNUPGHOME: home }, stdio: 'ignore' });
  } catch {
    // No agent running.
  }
}

export function removeHome(home: string): void {
  killAgent(home);
  rmSync(home, { recursive: true, force: true });
}

export interface TestKey {
  fingerprint: string;
  armored: string;
}

/** Creates an ed25519 primary key with an encryption subkey and exports both. */
export function createKey({ passphrase = '', userId = 'Test User (ci) <test@example.com>', usage = 'sign', expired = false } = {}): TestKey {
  const home = tempDir('gk-');
  try {
    // An expired key is made in the past with a one-day lifetime.
    // --utf8-strings: under LC_ALL=C, GnuPG 2.4 would read the user ID as Latin-1.
    const auth = ['--utf8-strings', '--pinentry-mode', 'loopback', '--passphrase', passphrase, ...(expired ? ['--faked-system-time', '20200101T000000!'] : [])];
    gpgIn(home, [...auth, '--quick-gen-key', userId, 'ed25519', usage, expired ? '1d' : 'never']);
    const fingerprint = /^fpr:+([0-9A-F]{40,64}):/m.exec(gpgIn(home, ['--with-colons', '--list-secret-keys']))![1]!;
    gpgIn(home, [...auth, '--quick-add-key', fingerprint, 'cv25519', 'encr', 'never']);
    const armored = gpgIn(home, [...auth, '--armor', '--export-secret-keys', fingerprint]);
    return { fingerprint, armored };
  } finally {
    removeHome(home);
  }
}
