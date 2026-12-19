import { Runtime } from './lib/actions.ts';
import { cleanup } from './run.ts';

const rt = new Runtime();
await cleanup(rt.env['STATE_home'] ?? '', rt.env['STATE_created'] === 'true', rt.log);
