// GnuPG runner bound to one home directory. Secrets only ever go through stdin.
import { exec, type ExecResult } from './lib/exec.ts';
import { parseSecretKeys, type SecretKey } from './key.ts';

export const MINIMUM_VERSION = [2, 4] as const;

const KEEP = ['PATH', 'HOME', 'TMPDIR'] as const;

/** Reads the version from `gpg --version` output and fails below the minimum. */
export function parseVersion(text: string): string {
  const m = /^gpg \(GnuPG\) (\d+)\.(\d+)\.(\d+)/m.exec(text);
  if (!m) throw new Error(`could not read the GnuPG version from '${text.split('\n')[0]}'`);
  const version = `${m[1]}.${m[2]}.${m[3]}`;
  const [major, minor] = [Number(m[1]), Number(m[2])];
  if (major < MINIMUM_VERSION[0] || (major === MINIMUM_VERSION[0] && minor < MINIMUM_VERSION[1])) {
    throw new Error(`GnuPG ${version} is not supported; ${MINIMUM_VERSION.join('.')} or later is required`);
  }
  return version;
}

export class Gpg {
  readonly home: string;
  readonly #env: NodeJS.ProcessEnv;

  constructor(home: string, env: NodeJS.ProcessEnv = process.env) {
    this.home = home;
    // gpg starts a long-lived agent that keeps this environment, so it gets nothing else.
    const inherited = Object.fromEntries(KEEP.flatMap((name) => (env[name] === undefined ? [] : [[name, env[name]]])));
    this.#env = { ...inherited, GNUPGHOME: home, LC_ALL: 'C' };
  }

  #gpg(args: readonly string[], input?: string | Uint8Array): Promise<ExecResult> {
    return exec('gpg', ['--batch', '--no-tty', ...args], { env: this.#env, ...(input === undefined ? {} : { input }) });
  }

  async version(): Promise<string> {
    return parseVersion((await this.#gpg(['--version'])).stdout);
  }

  /** Makes a running agent read `gpg-agent.conf` again; a no-op when none runs. */
  async reloadAgent(): Promise<void> {
    await exec('gpgconf', ['--reload', 'gpg-agent'], { env: this.#env });
  }

  async killAgent(): Promise<void> {
    await exec('gpgconf', ['--kill', 'gpg-agent'], { env: this.#env });
  }

  /** Imports keys and returns the primary fingerprints gpg reported. */
  async import(key: string | Uint8Array): Promise<string[]> {
    const { stdout } = await this.#gpg(['--status-fd', '1', '--import'], key);
    return [...new Set(Array.from(stdout.matchAll(/^\[GNUPG:\] IMPORT_OK \d+ ([0-9A-F]+)$/gm), (m) => m[1]!))];
  }

  async secretKeys(): Promise<SecretKey[]> {
    return parseSecretKeys((await this.#gpg(['--with-colons', '--with-keygrip', '--list-secret-keys'])).stdout);
  }

  /** Caches the passphrase in the agent for each keygrip until the agent stops. */
  async presetPassphrase(keygrips: readonly string[], passphrase: string): Promise<void> {
    const hex = Buffer.from(passphrase, 'utf8').toString('hex').toUpperCase();
    const commands = keygrips.map((grip) => `PRESET_PASSPHRASE ${grip} -1 ${hex}\n`).join('') + '/bye\n';
    const { stdout } = await exec('gpg-connect-agent', [], { env: this.#env, input: commands });
    const replies = stdout.split(/\r?\n/).filter((line) => /^(OK|ERR)\b/.test(line));
    const failed = replies.find((line) => line.startsWith('ERR'));
    if (failed || replies.length < keygrips.length) throw new Error(`gpg-agent rejected the passphrase: ${failed ?? 'no reply'}`);
  }

  /** Signs a probe with no pinentry, so it fails unless the key is usable non-interactively. */
  async sign(fingerprint: string): Promise<void> {
    await this.#gpg(['--pinentry-mode', 'error', '--local-user', fingerprint, '--detach-sign', '--output', '-'], 'probe');
  }
}
