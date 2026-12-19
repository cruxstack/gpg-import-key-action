import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { after, before, describe, it } from 'node:test';
import { runAction } from './helpers/action.ts';
import { createKey, removeHome, tempDir, type TestKey } from './helpers/keys.ts';

describe('action', () => {
  let key: TestKey;
  let temp: string;

  before(() => {
    key = createKey({ passphrase: 'pw' });
    temp = tempDir('ge-');
  });

  after(() => removeHome(temp));

  it('imports the key, exports GNUPGHOME, masks secrets and cleans up in post', async () => {
    const env = { RUNNER_TEMP: temp };
    const result = await runAction({ 'gpg-private-key': key.armored, 'gpg-passphrase': 'pw' }, { env });
    assert.equal(result.code, 0, result.stdout + result.stderr);

    const home = result.outputs['gpg-home']!;
    assert.ok(home.startsWith(`${temp}/gnupg-`));
    assert.equal(result.outputs['key-fingerprint'], key.fingerprint);
    assert.deepEqual(result.exported, { GNUPGHOME: home });
    assert.deepEqual(result.state, { home, created: 'true' });
    assert.ok(result.stdout.includes('::add-mask::pw\n'));
    assert.ok(!result.stdout.includes('::add-mask::-----BEGIN'));
    assert.ok(result.stdout.split('\n').filter((l) => l.startsWith('::add-mask::')).length > 3);

    const post = await runAction({}, { entry: 'post.js', env: { ...env, STATE_home: home, STATE_created: 'true' } });
    assert.equal(post.code, 0, post.stdout + post.stderr);
    assert.equal(existsSync(home), false);
  });

  it('leaves state for the post step when the import fails', async () => {
    const env = { RUNNER_TEMP: temp };
    const result = await runAction({ 'gpg-private-key': key.armored, 'gpg-passphrase': 'wrong' }, { env });
    assert.equal(result.code, 1);
    assert.match(result.stdout, /::error::the key cannot sign non-interactively/);
    assert.deepEqual(result.exported, {});
    const home = result.state['home']!;
    assert.ok(home.startsWith(`${temp}/gnupg-`));
    assert.equal(result.state['created'], 'true');

    const post = await runAction({}, { entry: 'post.js', env: { ...env, STATE_home: home, STATE_created: 'true' } });
    assert.equal(post.code, 0, post.stdout + post.stderr);
    assert.equal(existsSync(home), false);
  });

  it('fails the step on bad input', async () => {
    const result = await runAction({ 'gpg-private-key': 'not a key' }, { env: { RUNNER_TEMP: temp } });
    assert.equal(result.code, 1);
    assert.match(result.stdout, /::error::gpg-private-key must be an ASCII-armored private key/);
    assert.deepEqual(result.outputs, {});
  });
});
