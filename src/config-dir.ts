import { homedir } from 'node:os';
import { join } from 'node:path';

/** The user config tree. `SSHEPHERD_CONFIG_DIR` points every read and write at another one, such as
 *  a migrated copy under review; the per-file variables still win over it. */
export function configDir(): string {
  const override = process.env.SSHEPHERD_CONFIG_DIR;
  return override && override.length > 0 ? override : join(homedir(), '.config', 'sshepherd');
}
