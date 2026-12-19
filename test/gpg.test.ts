import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { parseVersion } from '../src/gpg.ts';

describe('parseVersion', () => {
  it('accepts 2.4 and later', () => {
    assert.equal(parseVersion('gpg (GnuPG) 2.4.4\nlibgcrypt 1.10.3\n'), '2.4.4');
    assert.equal(parseVersion('gpg (GnuPG) 2.5.24\n'), '2.5.24');
    assert.equal(parseVersion('gpg (GnuPG) 3.0.0\n'), '3.0.0');
  });

  it('rejects older versions and unknown output', () => {
    assert.throws(() => parseVersion('gpg (GnuPG) 2.2.27\n'), /2\.2\.27 is not supported; 2\.4 or later/);
    assert.throws(() => parseVersion('gpg (GnuPG) 1.4.23\n'), /not supported/);
    assert.throws(() => parseVersion('something else\n'), /could not read the GnuPG version from 'something else'/);
  });
});
