import { isAbsolute } from 'node:path';
import { tmpdir } from 'node:os';
import { InputError, type Env, type Inputs } from './lib/actions.ts';
import { decodeKey } from './key.ts';

export interface Config {
  key: string | Uint8Array;
  passphrase: string;
  /** Absolute home directory; a new private one is created under `tempRoot` when empty. */
  home: string;
  tempRoot: string;
}

export function readConfig(inputs: Inputs, env: Env): Config {
  const keyInput = inputs.required('gpg-private-key');
  const home = inputs.get('gpg-home');
  if (home && !isAbsolute(home)) throw new InputError('gpg-home', `must be an absolute path, got '${home}'`);
  return {
    key: decodeKey(keyInput),
    passphrase: inputs.get('gpg-passphrase'),
    home,
    tempRoot: env['RUNNER_TEMP'] || tmpdir(),
  };
}
