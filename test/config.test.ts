import assert from 'node:assert/strict';
import { tmpdir } from 'node:os';
import { describe, it } from 'node:test';
import { Inputs } from '../src/lib/actions.ts';
import { readConfig } from '../src/config.ts';

const KEY = '-----BEGIN PGP PRIVATE KEY BLOCK-----\nx\n-----END PGP PRIVATE KEY BLOCK-----';
const read = (inputs: Record<string, string> = {}, env: Record<string, string> = {}) =>
  readConfig(new Inputs({ 'INPUT_GPG-PRIVATE-KEY': KEY, ...inputs }), env);

describe('readConfig', () => {
  it('applies defaults', () => {
    const config = read({}, { RUNNER_TEMP: '/runner/temp' });
    assert.equal(config.key, `${KEY}\n`);
    assert.equal(config.passphrase, '');
    assert.equal(config.home, '');
    assert.equal(config.tempRoot, '/runner/temp');
    assert.equal(read().tempRoot, tmpdir());
  });

  it('reads an absolute home and the passphrase', () => {
    assert.equal(read({ 'INPUT_GPG-HOME': '/abs/home' }).home, '/abs/home');
    assert.equal(read({ 'INPUT_GPG-PASSPHRASE': ' secret ' }).passphrase, 'secret');
    assert.throws(() => read({ 'INPUT_GPG-HOME': '.gnupg' }), /gpg-home' must be an absolute path, got '\.gnupg'/);
    assert.throws(() => read({ 'INPUT_GPG-HOME': '~/.gnupg' }), /must be an absolute path/);
  });

  it('requires a private key', () => {
    assert.throws(() => read({ 'INPUT_GPG-PRIVATE-KEY': '' }), /gpg-private-key' is required/);
    assert.throws(() => read({ 'INPUT_GPG-PRIVATE-KEY': 'nope!' }), /ASCII-armored/);
  });
});
