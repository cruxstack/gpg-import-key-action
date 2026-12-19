import { runAction } from './lib/actions.js';
import { readConfig } from './config.js';
import { prepareHome, run } from './run.js';
await runAction(async (rt) => {
    const armorLine = /^-----(BEGIN|END) PGP/;
    rt.mask(rt.inputs.get('gpg-private-key').split('\n').filter((line) => !armorLine.test(line)).join('\n'));
    rt.mask(rt.inputs.get('gpg-passphrase'));
    const config = readConfig(rt.inputs, rt.env);
    const home = prepareHome(config);
    // Saved first so the post step cleans up after a failed import too.
    rt.saveState({ home: home.path, created: String(home.created) });
    const outputs = await run(config, home.path, rt.log);
    rt.exportVariables({ GNUPGHOME: home.path });
    return outputs;
});
