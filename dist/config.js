import { isAbsolute } from 'node:path';
import { tmpdir } from 'node:os';
import { InputError } from './lib/actions.js';
import { decodeKey } from './key.js';
export function readConfig(inputs, env) {
    const keyInput = inputs.required('gpg-private-key');
    const home = inputs.get('gpg-home');
    if (home && !isAbsolute(home))
        throw new InputError('gpg-home', `must be an absolute path, got '${home}'`);
    return {
        key: decodeKey(keyInput),
        passphrase: inputs.get('gpg-passphrase'),
        home,
        tempRoot: env['RUNNER_TEMP'] || tmpdir(),
    };
}
