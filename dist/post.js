import { Runtime } from './lib/actions.js';
import { cleanup } from './run.js';
const rt = new Runtime();
await cleanup(rt.env['STATE_home'] ?? '', rt.env['STATE_created'] === 'true', rt.log);
