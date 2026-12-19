import { appendFileSync, chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import type { Log, OutputValue } from './lib/actions.ts';
import { ExecError } from './lib/exec.ts';
import { Gpg } from './gpg.ts';
import { parseUserId } from './key.ts';
import type { Config } from './config.ts';

export interface Home {
  path: string;
  /** Whether the action created the home and so owns its removal. */
  created: boolean;
}

const AGENT_OPTION = 'allow-preset-passphrase';

/** Creates the home, or makes an existing one private. */
export function prepareHome(config: Config): Home {
  const created = !config.home || !existsSync(config.home);
  const path = config.home || mkdtempSync(join(config.tempRoot, 'gnupg-'));
  mkdirSync(path, { recursive: true, mode: 0o700 });
  chmodSync(path, 0o700);
  return { path, created };
}

function allowPreset(home: string): void {
  const file = join(home, 'gpg-agent.conf');
  const current = existsSync(file) ? readFileSync(file, 'utf8') : '';
  if (current.split(/\r?\n/).some((line) => line.trim() === AGENT_OPTION)) return;
  appendFileSync(file, `${current && !current.endsWith('\n') ? '\n' : ''}${AGENT_OPTION}\n`, { mode: 0o600 });
}

const lastLine = (error: unknown): string =>
  (error instanceof ExecError ? error.stderr : String(error)).trim().split(/\r?\n/).at(-1)?.replace(/^gpg: /, '') ?? '';

export async function run(config: Config, home: string, log: Log, makeGpg = (h: string) => new Gpg(h)): Promise<Record<string, OutputValue>> {
  const gpg = makeGpg(home);
  log.info(`Using GnuPG ${await gpg.version()} with home ${home}`);

  allowPreset(home);
  await gpg.reloadAgent();

  const imported = new Set(await gpg.import(config.key));
  const keys = (await gpg.secretKeys()).filter((k) => imported.has(k.fingerprint));
  if (keys.length === 0) throw new Error('gpg-private-key did not contain a secret key');
  if (keys.length > 1) throw new Error(`gpg-private-key contains ${keys.length} secret keys; provide one`);
  const key = keys[0]!;
  log.info(`Imported ${key.fingerprint} (${key.userIds[0] ?? 'no user ID'})`);

  if (!key.canSign) throw new Error(`${key.fingerprint} cannot sign; it is expired or revoked, or has no signing key`);
  if (config.passphrase) await gpg.presetPassphrase(key.keygrips, config.passphrase);
  try {
    await gpg.sign(key.fingerprint);
  } catch (error) {
    const hint = config.passphrase ? 'check gpg-passphrase' : 'set gpg-passphrase if the key is protected';
    throw new Error(`the key cannot sign non-interactively (${lastLine(error)}); ${hint}`);
  }

  const { name, email } = parseUserId(key.userIds[0] ?? '');
  return {
    'key-fingerprint': key.fingerprint,
    'key-id': key.keyId,
    'key-name': name,
    'key-email': email,
    'gpg-home': home,
  };
}

/** Stops the agent and removes the home when the action created it. */
export async function cleanup(home: string, created: boolean, log: Log, makeGpg = (h: string) => new Gpg(h)): Promise<void> {
  if (!home || !existsSync(home)) return;
  try {
    await makeGpg(home).killAgent();
  } catch (error) {
    log.warning(`could not stop gpg-agent: ${lastLine(error)}`);
  }
  if (created) rmSync(home, { recursive: true, force: true });
  log.info(created ? `Removed ${home}` : `Stopped gpg-agent for ${home}`);
}
