import assert from 'node:assert/strict';
import { buildSync } from 'esbuild';

const bundle = buildSync({
  entryPoints: ['src/storage/index.ts'], bundle: true, write: false, format: 'esm',
});
const { storageManager, DEFAULT_STORAGE } = await import(
  'data:text/javascript;base64,' + Buffer.from(bundle.outputFiles[0].contents).toString('base64')
);
const db = structuredClone(DEFAULT_STORAGE);
globalThis.chrome = {
  runtime: {},
  storage: { local: {
    get: (_, callback) => setImmediate(callback, structuredClone(db)),
    async set(values, callback) {
      await new Promise(resolve => setImmediate(resolve));
      Object.assign(db, structuredClone(values));
      callback?.();
    },
  } },
};
const record = hostname => storageManager.recordScan({ hostname, timestamp: Date.now() });
await Promise.all(['a.test', 'b.test', 'c.test'].map(record));
assert.deepEqual(db.history.map(scan => scan.hostname), ['c.test', 'b.test', 'a.test']);
await Promise.all([record('d.test'), storageManager.clearHistory(), record('e.test')]);
assert.deepEqual(db.history.map(scan => scan.hostname), ['e.test']);
console.log('History checks passed');
