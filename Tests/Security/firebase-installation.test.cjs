const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {hash} = require('node:crypto');
const {verify} = require('../../scripts/verify-firebase-tools.cjs');

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'myterm-firebase-install-'));
  t.after(() => fs.rmSync(root, {recursive:true, force:true}));
  const write = (file, value) => { const p=path.join(root,file);fs.mkdirSync(path.dirname(p),{recursive:true});fs.writeFileSync(p,JSON.stringify(value)); };
  const manifest = {devDependencies:{'firebase-tools':'16.0.1','@firebase/rules-unit-testing':'6.0.0'}};
  const lock = {packages:{'':manifest}};
  write('package.json',manifest);
  for(const [name,version] of Object.entries({'firebase-tools':'16.0.1','@firebase/rules-unit-testing':'6.0.0','stream-json':'3.7.0','stream-chain':'4.2.5','csv-parse':'7.0.2','tar':'8.1.9','superstatic':'12.0.0','minimatch':'11.0.10'})) {
    const peerDependencies = name === '@firebase/rules-unit-testing' ? {firebase:'^13.0.0'} : undefined;
    write('node_modules/'+name+'/package.json',{name,version,main:'index.js',peerDependencies});
    fs.writeFileSync(path.join(root,'node_modules',name,'index.js'),'throw Error("must not execute package code");');
    lock.packages['node_modules/'+name]={version,peerDependencies};
  }
  write('package-lock.json',lock);
  const sources = ['firebase-tools/lib/fsAsync.js', 'superstatic/lib/utils/patterns.js'].map(name => {
    const relative = path.join('node_modules', name);
    const file = path.join(root, relative);
    const installed = fs.readFileSync(path.resolve(__dirname, '../..', relative), 'utf8');
    fs.mkdirSync(path.dirname(file), {recursive: true});
    fs.writeFileSync(file, installed);
    return file;
  });
  return {root,write,manifest,lock,sources};
}
test('both upstream minimatch consumers are verified without rewriting either source', t => {
  const {root, sources} = fixture(t);
  const before = sources.map(file => fs.readFileSync(file));
  verify(root);
  verify(root);
  assert.deepEqual(sources.map(file => fs.readFileSync(file)), before);
});
for (const [index, consumer] of ['firebase-tools', 'superstatic'].entries()) {
  test(`drift in ${consumer} stops preparation before any writes`, t => {
    const {root, sources} = fixture(t);
    fs.appendFileSync(sources[index], '// unexpected change');
    const before = sources.map(file => fs.readFileSync(file));
    assert.throws(() => verify(root), /Unreviewed minimatch import/);
    assert.deepEqual(sources.map(file => fs.readFileSync(file)), before);
  });
}
test('preparation refuses redirected source files even if the target bytes match', t => {
  const {root, sources} = fixture(t);
  const target = path.join(root, 'redirected.js');
  fs.renameSync(sources[1], target);
  fs.symlinkSync(target, sources[1]);
  const before = fs.readFileSync(target);
  assert.throws(() => verify(root), /Unexpected Firebase import path/);
  assert.deepEqual(fs.readFileSync(target), before);
});
test('a different locked matcher version requires review before preparation', t => {
  const {root, write, lock} = fixture(t);
  const dir = 'node_modules/minimatch';
  write(dir + '/package.json', {name: 'minimatch', version: '11.0.1', main: 'index.js'});
  lock.packages[dir].version = '11.0.1';
  write('package-lock.json', lock);
  assert.throws(() => verify(root), /Unreviewed minimatch or consumer version/);
});
test('read-only check accepts a complete locked installation without executing packages',t=>{
  const {root}=fixture(t);assert.doesNotThrow(()=>verify(root));
});
test('stale CLI is rejected',t=>{
  const {root,write}=fixture(t);write('node_modules/firebase-tools/package.json',{name:'firebase-tools',version:'15.30.2',main:'index.js'});
  assert.throws(()=>verify(root),/differs from lockfile/);
});
for (const dependency of ['stream-json', 'tar']) test(`missing ${dependency} is rejected`,t=>{
  const {root}=fixture(t);fs.rmSync(path.join(root,'node_modules',dependency),{recursive:true});assert.throws(()=>verify(root));
});
test('manifest and lockfile mismatch is rejected',t=>{
  const {root,write,manifest}=fixture(t);manifest.devDependencies['firebase-tools']='15.32.0';write('package.json',manifest);assert.throws(()=>verify(root),/matching manifest/);
});
test('unlocked nested dependency cannot shadow the reviewed dependency',t=>{
  const {root,write}=fixture(t);const p='node_modules/firebase-tools/node_modules/stream-json';
  write(p+'/package.json',{name:'stream-json',version:'1.9.1',main:'index.js'});fs.writeFileSync(path.join(root,p,'index.js'),'');
  assert.throws(()=>verify(root),/differs from lockfile/);
});

test('stale locked Rules peer metadata is rejected without loading package code',t=>{
  const {root,write,lock}=fixture(t);
  lock.packages['node_modules/@firebase/rules-unit-testing'].peerDependencies.firebase='13.0.0';
  write('package-lock.json',lock);
  assert.throws(()=>verify(root),/peer requirements differ/);
});
test('missing locked Rules peer metadata is rejected',t=>{
  const {root,write,lock}=fixture(t);
  delete lock.packages['node_modules/@firebase/rules-unit-testing'].peerDependencies;
  write('package-lock.json',lock);
  assert.throws(()=>verify(root),/peer requirements differ/);
});

test('installed emulator handlers retain the reviewed upstream fix without executing them', () => {
  // Exact bytes from the integrity-verified npm archive: the Hub now returns
  // after rejecting an Origin, and async handlers forward failures correctly.
  // Do not launch the Hub or send requests to test this source-level update.
  const expected = {
    'lib/emulator/hub.js': '2da5e7a26d68fe8bc7f057b85a1cce4b51dcc454f3c23b49de61e0fe11164bd5',
    'lib/emulator/shared/express.js': 'baa0882f5be6d6607da076d7a26e6af3b2c5e3a567edde6badbdb5b4b1893ec8',
  };
  const root = path.resolve(__dirname, '../../node_modules/firebase-tools');
  assert.equal(JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).version, '16.0.1');
  for (const [relative, digest] of Object.entries(expected)) {
    assert.equal(hash('sha256', fs.readFileSync(path.join(root, relative))), digest, relative);
  }
});
