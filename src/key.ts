// Private key decoding and `gpg --with-colons` parsing.

const ARMORED_PRIVATE = /-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]+?-----END PGP PRIVATE KEY BLOCK-----/;
const ARMORED_PUBLIC = /-----BEGIN PGP PUBLIC KEY BLOCK-----/;
const SECRET_KEY_TAG = 5;

/** OpenPGP packet tag of the first byte, for both header formats. */
function packetTag(first: number): number | undefined {
  if (!(first & 0x80)) return undefined;
  return first & 0x40 ? first & 0x3f : (first >> 2) & 0x0f;
}

function armored(text: string): string | undefined {
  if (ARMORED_PUBLIC.test(text) && !ARMORED_PRIVATE.test(text)) {
    throw new Error("gpg-private-key is a public key; export it with 'gpg --export-secret-keys --armor'");
  }
  return ARMORED_PRIVATE.exec(text.replaceAll('\r\n', '\n'))?.[0].concat('\n');
}

/** Accepts an ASCII-armored private key, or the base64 encoding of an armored or binary one. */
export function decodeKey(text: string): string | Uint8Array {
  const direct = armored(text);
  if (direct) return direct;
  const compact = text.replace(/\s+/g, '');
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) {
    const bytes = Buffer.from(compact, 'base64');
    const decoded = armored(bytes.toString('utf8'));
    if (decoded) return decoded;
    if (bytes.length > 1 && packetTag(bytes[0]!) === SECRET_KEY_TAG) return new Uint8Array(bytes);
  }
  throw new Error('gpg-private-key must be an ASCII-armored private key or its base64 encoding');
}

export interface SecretKey {
  fingerprint: string;
  keyId: string;
  userIds: string[];
  /** Keygrips of the primary key and every subkey. */
  keygrips: string[];
  /** Whether the key or one of its subkeys can sign. */
  canSign: boolean;
}

/**
 * Reverses gpg's `\xNN` escaping in colon listings. GnuPG 2.4 escapes each non-ASCII byte and 2.5
 * prints raw UTF-8, so escapes become bytes and the result is decoded as UTF-8.
 */
function unescape(field: string): string {
  const parts: Buffer[] = [];
  let last = 0;
  for (const m of field.matchAll(/\\x([0-9a-fA-F]{2})/g)) {
    parts.push(Buffer.from(field.slice(last, m.index), 'utf8'), Buffer.from([parseInt(m[1]!, 16)]));
    last = m.index + m[0].length;
  }
  parts.push(Buffer.from(field.slice(last), 'utf8'));
  return Buffer.concat(parts).toString('utf8');
}

export function parseSecretKeys(colons: string): SecretKey[] {
  const keys: SecretKey[] = [];
  let current: SecretKey | undefined;
  let record = '';
  for (const line of colons.split(/\r?\n/)) {
    const f = line.split(':');
    const type = f[0] ?? '';
    if (type === 'sec') {
      current = { fingerprint: '', keyId: f[4] ?? '', userIds: [], keygrips: [], canSign: (f[11] ?? '').includes('S') };
      keys.push(current);
    }
    if (!current) continue;
    if (type === 'sec' || type === 'ssb') record = type;
    else if (type === 'fpr' && record === 'sec' && !current.fingerprint) current.fingerprint = f[9] ?? '';
    else if (type === 'grp' && f[9]) current.keygrips.push(f[9]);
    else if (type === 'uid' && f[9]) current.userIds.push(unescape(f[9]));
  }
  return keys;
}

/** Splits `Name (Comment) <email>` into its name and email. */
export function parseUserId(userId: string): { name: string; email: string } {
  const email = /<([^<>]*)>\s*$/.exec(userId)?.[1] ?? '';
  const name = userId
    .replace(/<[^<>]*>\s*$/, '')
    .replace(/\([^()]*\)\s*$/, '')
    .trim();
  return { name, email };
}
