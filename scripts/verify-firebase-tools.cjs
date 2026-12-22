#!/usr/bin/env node
// Both minimatch consumers now use the reviewed upstream APIs without local edits.
const fs = require('node:fs');
const path = require('node:path');
const {hash} = require('node:crypto');
const {createRequire} = require('node:module');

const minimatchImports = [
  {name: 'firebase-tools', version: '16.0.1', source: 'lib/fsAsync.js',
   upstream: 'a2d9d58090ce5406da6724725c4aa66da61673518507d0664b3dfdf2fec56efe'},
  {name: 'superstatic', version: '12.0.0', source: 'lib/utils/patterns.js',
   upstream: '81b8dc2b2190978be2105c0de6654607ee91786593b7ef2d9813ad53c3d73de3'},
];

function verify(root = path.resolve(__dirname, '..')) {
  root = fs.realpathSync(root);
  const read = file => JSON.parse(fs.readFileSync(file, 'utf8'));
  const manifest = read(path.join(root, 'package.json'));
  const lock = read(path.join(root, 'package-lock.json'));
  const pinned = manifest.devDependencies['firebase-tools'];
  if (!/^\d+\.\d+\.\d+$/.test(pinned) || lock.packages[''].devDependencies['firebase-tools'] !== pinned) {
    throw Error('Firebase CLI must have an exact matching manifest/lockfile version');
  }
  function checkedPackage(resolver, name) {
    let dir = path.dirname(resolver.resolve(name));
    while (dir !== path.dirname(dir)) {
      const file = path.join(dir, 'package.json');
      if (fs.existsSync(file) && read(file).name === name) {
        const installed = read(file);
        const relative = path.relative(root, dir).split(path.sep).join('/');
        const expected = lock.packages[relative];
        if (!relative.startsWith('node_modules/') || !expected || installed.version !== expected.version) {
          throw Error(name + ': installation differs from lockfile; run npm ci');
        }
        const peers = value => Object.entries(value || {}).sort(([a], [b]) => a.localeCompare(b));
        if (JSON.stringify(peers(installed.peerDependencies)) !== JSON.stringify(peers(expected.peerDependencies))) {
          throw Error(name + ': peer requirements differ from the installed official package');
        }
        return {file, version: installed.version};
      }
      dir = path.dirname(dir);
    }
    throw Error(name + ': package metadata not found');
  }
  const cli = checkedPackage(createRequire(path.join(root, 'package.json')), 'firebase-tools');
  if (cli.version !== pinned) throw Error('Firebase CLI installation differs from manifest');
  const rules = checkedPackage(createRequire(path.join(root, 'package.json')), '@firebase/rules-unit-testing');
  if (rules.version !== manifest.devDependencies['@firebase/rules-unit-testing'] ||
      rules.version !== lock.packages[''].devDependencies['@firebase/rules-unit-testing']) {
    throw Error('Firebase Rules test version differs from manifest/lockfile');
  }
  const resolver = createRequire(cli.file);
  for (const name of ['stream-json', 'stream-chain', 'csv-parse', 'tar']) checkedPackage(resolver, name);

  for (const spec of minimatchImports) {
    const consumer = spec.name === 'firebase-tools' ? cli : checkedPackage(resolver, spec.name);
    const file = path.join(path.dirname(consumer.file), spec.source);
    if (fs.realpathSync(file) !== file || !fs.statSync(file).isFile()) {
      throw Error('Unexpected Firebase import path: ' + file);
    }
    const matcher = checkedPackage(createRequire(file), 'minimatch');
    if (consumer.version !== spec.version || matcher.version !== '11.0.10') {
      throw Error('Unreviewed minimatch or consumer version for ' + spec.name);
    }
    if (hash('sha256', fs.readFileSync(file)) !== spec.upstream) {
      throw Error('Unreviewed minimatch import in ' + spec.name);
    }
  }
}

module.exports = {verify};
if (require.main === module) {
  try {
    const args = process.argv.slice(2);
    if (args.length && (args.length !== 1 || args[0] !== '--apply-minimatch')) {
      throw Error('Expected no arguments or --apply-minimatch');
    }
    // Keep the existing CI preparation flag as a read-only verification entry point.
    verify();
    console.log('Firebase tool installation and minimatch imports verified.');
  }
  catch (error) { console.error('Firebase installation verification failed: ' + error.message); process.exitCode = 1; }
}
