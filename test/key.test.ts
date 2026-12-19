import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { decodeKey, parseSecretKeys, parseUserId } from '../src/key.ts';

const ARMORED = '-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nxVgEZ\n=abcd\n-----END PGP PRIVATE KEY BLOCK-----\n';
const b64 = (s: string | Uint8Array): string => Buffer.from(s).toString('base64');

describe('decodeKey', () => {
  it('accepts an armored key and normalizes line endings', () => {
    assert.equal(decodeKey(`junk\r\n${ARMORED.replaceAll('\n', '\r\n')}trailer`), ARMORED);
  });

  it('accepts the base64 encoding of an armored key, wrapped or not', () => {
    const encoded = b64(ARMORED);
    assert.equal(decodeKey(encoded), ARMORED);
    assert.equal(decodeKey(encoded.replace(/(.{20})/g, '$1\n')), ARMORED);
  });

  it('accepts the base64 encoding of a binary secret key in either packet format', () => {
    const newFormat = new Uint8Array([0xc5, 0x58, 0x04]);
    const oldFormat = new Uint8Array([0x95, 0x01, 0x04]);
    assert.deepEqual(decodeKey(b64(newFormat)), newFormat);
    assert.deepEqual(decodeKey(b64(oldFormat)), oldFormat);
  });

  it('rejects public keys and anything else', () => {
    assert.throws(() => decodeKey('-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----'), /is a public key/);
    assert.throws(() => decodeKey(b64(new Uint8Array([0xc6, 0x01]))), /ASCII-armored private key/);
    assert.throws(() => decodeKey(b64('hello')), /ASCII-armored private key/);
    assert.throws(() => decodeKey('not base64!'), /ASCII-armored private key/);
  });
});

describe('parseSecretKeys', () => {
  const colons = [
    'sec:u:255:22:AAAABBBBCCCCDDDD:1700000000:::u:::scESC:::+:::ed25519:::0:',
    'fpr:::::::::0123456789ABCDEF0123456789ABCDEF01234567:',
    'grp:::::::::GRIP1:',
    'uid:u::::1700000000::HASH::Jane Doe (ci\\x3a test) <jane@example.com>::::::::::0:',
    'uid:u::::1700000000::HASH::Zoë Ünal\\x0a <second@example.com>::::::::::0:',
    'uid:u::::1700000000::HASH::Jos\\xc3\\xa9 M\\xc3\\xbcller <jose@example.com>::::::::::0:',
    'ssb:u:255:18:EEEEFFFF00001111:1700000000::::::e:::+:::cv25519::',
    'fpr:::::::::FEDCBA9876543210FEDCBA9876543210FEDCBA98:',
    'grp:::::::::GRIP2:',
    'sec:u:255:22:1111222233334444:1700000000:::u:::cC:::+:::ed25519:::0:',
    'fpr:::::::::1111111111111111111111111111111111111111:',
    'grp:::::::::GRIP3:',
    '',
  ].join('\n');

  it('reads fingerprints, key IDs, user IDs, keygrips and signing capability', () => {
    assert.deepEqual(parseSecretKeys(`tru::1:1700000000:0:3:1:5\n${colons}`), [
      {
        fingerprint: '0123456789ABCDEF0123456789ABCDEF01234567',
        keyId: 'AAAABBBBCCCCDDDD',
        userIds: ['Jane Doe (ci: test) <jane@example.com>', 'Zoë Ünal\n <second@example.com>', 'José Müller <jose@example.com>'],
        keygrips: ['GRIP1', 'GRIP2'],
        canSign: true,
      },
      {
        fingerprint: '1111111111111111111111111111111111111111',
        keyId: '1111222233334444',
        userIds: [],
        keygrips: ['GRIP3'],
        canSign: false,
      },
    ]);
  });

  it('returns nothing for empty output', () => {
    assert.deepEqual(parseSecretKeys(''), []);
  });
});

describe('parseUserId', () => {
  it('splits name, comment and email', () => {
    assert.deepEqual(parseUserId('Jane Doe (ci: test) <jane@example.com>'), { name: 'Jane Doe', email: 'jane@example.com' });
    assert.deepEqual(parseUserId('Jane Doe <jane@example.com>'), { name: 'Jane Doe', email: 'jane@example.com' });
    assert.deepEqual(parseUserId('<only@example.com>'), { name: '', email: 'only@example.com' });
    assert.deepEqual(parseUserId('Just A Name'), { name: 'Just A Name', email: '' });
    assert.deepEqual(parseUserId(''), { name: '', email: '' });
  });
});
