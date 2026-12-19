import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import type { Log } from '../src/lib/actions.ts';
import type { Config } from '../src/config.ts';
import { Gpg } from '../src/gpg.ts';
import { decodeKey } from '../src/key.ts';
import { cleanup, prepareHome, run } from '../src/run.ts';
import { createKey, gpgIn, removeHome, tempDir, type TestKey } from './helpers/keys.ts';

const PASSPHRASE = 'correct horse: battery staple ✓';
const USER_ID = 'José Müller (release: v1) <jose@example.com>';

function recorder() {
  const lines: string[] = [];
  const log: Log = {
    debug: () => {},
    info: (m) => lines.push(m),
    warning: (m) => lines.push(`warning: ${m}`),
    error: (m) => lines.push(`error: ${m}`),
    annotate: () => {},
    group: () => {},
    endGroup: () => {},
  };
  return { log, lines };
}

/** Environment of the gpg-agent serving a home, or undefined where the agent hides it. */
function agentEnvironment(home: string): string | undefined {
  const pid = execFileSync('pgrep', ['-f', `gpg-agent --homedir ${home}`], { encoding: 'utf8' }).trim().split('\n')[0]!;
  if (process.platform !== 'linux') return execFileSync('ps', ['-wwE', '-p', pid, '-o', 'command='], { encoding: 'utf8' });
  try {
    return readFileSync(`/proc/${pid}/environ`, 'utf8').replaceAll('\0', '\n');
  } catch (error) {
    // gpg-agent makes itself non-dumpable on Linux, which also hides its environment.
    if ((error as NodeJS.ErrnoException).code === 'EACCES') return undefined;
    throw error;
  }
}

describe('run', () => {
  let protectedKey: TestKey;
  let openKey: TestKey;
  let certOnlyKey: TestKey;
  let expiredKey: TestKey;
  let root: string;

  const config = (over: Partial<Config> & { armored: string }): Config => ({
    key: decodeKey(over.armored),
    passphrase: '',
    home: '',
    tempRoot: root,
    ...over,
  });
  const go = async (c: Config, log = recorder().log) => {
    const home = prepareHome(c);
    return { home, outputs: await run(c, home.path, log) };
  };

  before(() => {
    root = tempDir('gr-');
    protectedKey = createKey({ passphrase: PASSPHRASE, userId: USER_ID });
    openKey = createKey();
    certOnlyKey = createKey({ usage: 'cert' });
    expiredKey = createKey({ expired: true });
  });

  after(() => {
    for (const name of readdirSync(root)) removeHome(join(root, name));
    removeHome(root);
  });

  it('imports a protected key and unlocks it for later steps', async () => {
    const { log, lines } = recorder();
    process.env['INPUT_GPG-PASSPHRASE'] = 'leak-check-value';
    const { home, outputs } = await go(config({ armored: protectedKey.armored, passphrase: PASSPHRASE }), log).finally(() => {
      delete process.env['INPUT_GPG-PASSPHRASE'];
    });

    assert.equal(home.created, true);
    assert.equal(statSync(home.path).mode & 0o777, 0o700);
    assert.match(readFileSync(join(home.path, 'gpg-agent.conf'), 'utf8'), /^allow-preset-passphrase$/m);
    assert.deepEqual(outputs, {
      'key-fingerprint': protectedKey.fingerprint,
      'key-id': protectedKey.fingerprint.slice(-16),
      'key-name': 'José Müller',
      'key-email': 'jose@example.com',
      'gpg-home': home.path,
    });
    assert.ok(lines.includes(`Imported ${protectedKey.fingerprint} (${USER_ID})`));

    const signature = gpgIn(home.path, ['--pinentry-mode', 'error', '--local-user', protectedKey.fingerprint, '--armor', '--detach-sign', '--output', '-'], 'data');
    assert.match(signature, /BEGIN PGP SIGNATURE/);

    const agentEnv = agentEnvironment(home.path);
    if (agentEnv !== undefined) {
      assert.match(agentEnv, /GNUPGHOME=/);
      assert.doesNotMatch(agentEnv, /leak-check-value|INPUT_/);
    }
  });

  it('accepts a base64-encoded key', async () => {
    const encoded = Buffer.from(protectedKey.armored).toString('base64');
    const { outputs } = await go({ ...config({ armored: protectedKey.armored, passphrase: PASSPHRASE }), key: decodeKey(encoded) });
    assert.equal(outputs['key-fingerprint'], protectedKey.fingerprint);
  });

  it('imports an unprotected key without a passphrase', async () => {
    const { outputs } = await go(config({ armored: openKey.armored }));
    assert.equal(outputs['key-fingerprint'], openKey.fingerprint);
    assert.equal(outputs['key-name'], 'Test User');
  });

  it('fails when the passphrase is wrong or missing', async () => {
    await assert.rejects(go(config({ armored: protectedKey.armored, passphrase: 'wrong' })), /cannot sign non-interactively \(.+\); check gpg-passphrase$/);
    await assert.rejects(go(config({ armored: protectedKey.armored })), /cannot sign non-interactively \(.+\); set gpg-passphrase if the key is protected$/);
  });

  it('fails when the key cannot sign', async () => {
    await assert.rejects(go(config({ armored: certOnlyKey.armored })), new RegExp(`${certOnlyKey.fingerprint} cannot sign; it is expired or revoked`));
    await assert.rejects(go(config({ armored: expiredKey.armored })), new RegExp(`${expiredKey.fingerprint} cannot sign; it is expired or revoked`));
  });

  it('rejects more than one secret key', async () => {
    await assert.rejects(go(config({ armored: openKey.armored, key: openKey.armored + protectedKey.armored })), /contains 2 secret keys/);
  });

  it('uses an existing home and keeps its agent config', async () => {
    const path = join(root, 'existing');
    mkdirSync(path, { mode: 0o755 });
    writeFileSync(join(path, 'gpg-agent.conf'), 'default-cache-ttl 60');
    const { home } = await go(config({ armored: openKey.armored, home: path }));

    assert.deepEqual(home, { path, created: false });
    assert.equal(statSync(path).mode & 0o777, 0o700);
    assert.equal(readFileSync(join(path, 'gpg-agent.conf'), 'utf8'), 'default-cache-ttl 60\nallow-preset-passphrase\n');

    await go(config({ armored: openKey.armored, home: path }));
    assert.equal(readFileSync(join(path, 'gpg-agent.conf'), 'utf8'), 'default-cache-ttl 60\nallow-preset-passphrase\n');
  });

  it('creates a missing home and owns it', () => {
    const path = join(root, 'missing', 'home');
    assert.deepEqual(prepareHome(config({ armored: openKey.armored, home: path })), { path, created: true });
  });
});

describe('cleanup', () => {
  it('stops the agent and removes a home the action created', async () => {
    const home = tempDir('gc-');
    gpgIn(home, ['--list-secret-keys']);
    const { log, lines } = recorder();
    await cleanup(home, true, log);
    assert.equal(existsSync(home), false);
    assert.deepEqual(lines, [`Removed ${home}`]);
  });

  it('keeps a home it did not create and tolerates agent errors', async () => {
    const home = tempDir('gc-');
    const failing = (h: string) =>
      Object.assign(new Gpg(h), {
        killAgent: () => Promise.reject(new Error('boom')),
      });
    const { log, lines } = recorder();
    await cleanup(home, false, log, failing);
    assert.equal(existsSync(home), true);
    assert.deepEqual(lines, ['warning: could not stop gpg-agent: Error: boom', `Stopped gpg-agent for ${home}`]);
    removeHome(home);
  });

  it('does nothing without a home', async () => {
    const { log, lines } = recorder();
    await cleanup('', true, log);
    await cleanup('/does/not/exist', true, log);
    assert.deepEqual(lines, []);
  });
});
