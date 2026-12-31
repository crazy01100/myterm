const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {createRequire}=require('node:module');
const {once}=require('node:events');
const {Readable}=require('node:stream');
const {setTimeout: delay}=require('node:timers/promises');
const local=createRequire(path.resolve(__dirname,'../../package.json'));
const cli=createRequire(local.resolve('firebase-tools/package.json'));
function fixture(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'myterm-glob-'));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 for(const file of ['main.js','sub/nested.js','sub/schema.gql','sub/schema.graphql','.hidden','firebase-debug.log','sub/firebase-debug.1.log','.firebase/cache','ignored/secret.txt']){
  fs.mkdirSync(path.dirname(path.join(dir,file)),{recursive:true});fs.writeFileSync(path.join(dir,file),'fixture');
 }
 fs.symlinkSync('sub',path.join(dir,'linked'),'dir');return dir;
}
test('Firebase listFiles preserves exclusions, dotfiles and symlink traversal',t=>{
 const dir=fixture(t);const files=cli('./lib/listFiles.js').listFiles(dir,['ignored/**']).sort();
 assert.deepEqual(files,['.hidden','linked/nested.js','linked/schema.gql','linked/schema.graphql','main.js','sub/nested.js','sub/schema.gql','sub/schema.graphql'].sort());
});
test('Firebase recursive listing applies minimatch ignore rules', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'myterm-ignore-'));
  t.after(() => fs.rmSync(dir, {recursive: true, force: true}));
  fs.writeFileSync(path.join(dir, 'keep.txt'), 'keep');
  fs.writeFileSync(path.join(dir, 'ignored.tmp'), 'omit');
  const files = await cli('./lib/fsAsync.js').readdirRecursive({path: dir, ignoreStrings: ['*.tmp']});
  assert.deepEqual(files.map(file => path.basename(file.name)), ['keep.txt']);
});
test('Firebase CLI matches slash patterns relative to the selected directory', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'myterm-relative-ignore-'));
  t.after(() => fs.rmSync(dir, {recursive: true, force: true}));
  for (const relative of ['out/a.txt', 'nested/out/a.txt']) {
    const file = path.join(dir, relative);
    fs.mkdirSync(path.dirname(file), {recursive: true});
    fs.writeFileSync(file, 'fixture');
  }
  const files = await cli('./lib/fsAsync.js').readdirRecursive({path: dir, ignoreStrings: ['out/*']});
  assert.deepEqual(files.map(file => path.relative(dir, file.name)), [path.join('nested', 'out', 'a.txt')]);
});
test('superstatic matches only the configured Hosting path', () => {
  const hosting = createRequire(cli.resolve('superstatic/package.json'));
  const {configMatcher} = hosting('./lib/utils/patterns.js');
  assert.equal(configMatcher('/assets/a.css', {source: '/assets/**'}), true);
  assert.equal(configMatcher('/news/index.html', {source: '/assets/**'}), false);
});
test('Firebase listing honors parent and nested gitignore rules', async t => {
  const dir = fixture(t);
  fs.writeFileSync(path.join(dir, '.gitignore'), 'sub/*.gql\nsub/*.js\n*.log\n');
  fs.writeFileSync(path.join(dir, 'sub', '.gitignore'), '!nested.js\n*.graphql\n');
  const {readdirRecursive} = cli('./lib/fsAsync.js');
  const files = await readdirRecursive({path: path.join(dir, 'sub'), gitIgnoreRoot: dir,
    supportGitIgnore: true, ignoreSymlinks: true});
  assert.deepEqual(files.map(file => path.basename(file.name)).sort(), ['.gitignore', 'nested.js']);
  const withoutParents = await readdirRecursive({path: path.join(dir, 'sub'), supportGitIgnore: true});
  assert.ok(withoutParents.some(file => path.basename(file.name) === 'schema.gql'));
});
test('Firebase listing stops on unreadable gitignore instead of ignoring exclusions', async t => {
  const dir = fixture(t);
  const ignoreFile = path.join(dir, '.gitignore');
  fs.writeFileSync(ignoreFile, '*.js\n');
  const extra = cli('fs-extra');
  const original = extra.readFileSync;
  t.mock.method(extra, 'readFileSync', function(file, ...args) {
    if (file === ignoreFile) throw Object.assign(new Error('fixture read failure'), {code: 'EACCES'});
    return original.call(this, file, ...args);
  });
  const {readdirRecursive} = cli('./lib/fsAsync.js');
  await assert.rejects(readdirRecursive({path: dir, supportGitIgnore: true}), /Could not read .*\.gitignore/);
  await assert.rejects(readdirRecursive({path: path.join(dir, 'sub'), gitIgnoreRoot: dir,
    supportGitIgnore: true}), /Could not read .*\.gitignore/);
});
test('glob sync, async and stream preserve Data Connect style brace patterns',async t=>{
 const dir=fixture(t);const glob=cli('glob');const options={cwd:dir,absolute:true,nodir:true,follow:false};
 const expected=['sub/schema.gql','sub/schema.graphql'].map(f=>path.join(dir,f)).sort();
 const pattern='**/*.{gql,graphql}';
 assert.deepEqual(glob.sync(pattern,options).sort(),expected);
 assert.deepEqual((await glob.glob(pattern,options)).sort(),expected);
 const streamed=[];
 for await(const file of Readable.from(glob.globIterate(pattern,options)))streamed.push(file);
 assert.deepEqual(streamed.sort(),expected);
});
test('archiver file expansion and real zip contents retain filtering',async t=>{
 const dir=fixture(t);const archiver=cli('archiver');
 const ar=createRequire(cli.resolve('archiver'));const utils=ar('archiver-utils');
 assert.deepEqual(utils.file.expand({cwd:dir},['**/*.js','!sub/**']).sort(),['main.js']);
 const zip=archiver('zip',{zlib:{level:0}});const chunks=[];zip.on('data',c=>chunks.push(c));const ended=once(zip,'end');
 zip.glob('**/*.js',{cwd:dir,ignore:['sub/**','linked/**']});await zip.finalize();await ended;
 const bytes=Buffer.concat(chunks);assert.equal(bytes.readUInt32LE(0),0x04034b50);assert.ok(bytes.includes(Buffer.from('main.js')));assert.ok(!bytes.includes(Buffer.from('nested.js')));
});
test('Firebase glob selects only the intended files for isolated cleanup',async t=>{
 const dir=fixture(t);
 const files=await cli('glob').glob('sub/*.js',{cwd:dir,nodir:true});
 assert.deepEqual(files,['sub/nested.js']);
 for(const file of files)fs.unlinkSync(path.join(dir,file));
 assert.equal(fs.existsSync(path.join(dir,'sub/nested.js')),false);assert.equal(fs.existsSync(path.join(dir,'sub/schema.gql')),true);assert.equal(fs.existsSync(path.join(dir,'main.js')),true);
});
test('google-gax no longer depends on rimraf or picks it up from a parent install',()=>{
 const gax=createRequire(cli.resolve('google-gax'));
 const lock=local('./package-lock.json').packages;
 assert.ok(!Object.keys(lock).some(name=>name.endsWith('/node_modules/rimraf')||name==='node_modules/rimraf'));
 assert.throws(()=>gax.resolve('rimraf'),{code:'MODULE_NOT_FOUND'});
});
test('exegesis controller loader retains nested aliases',t=>{
 const dir=fixture(t);const ex=createRequire(cli.resolve('exegesis'));
 const {loadControllersSync}=ex('./controllers/loadControllers.js');
 const controllers=loadControllersSync(dir,'sub/*.js',file=>({file}));
 assert.equal(controllers['sub/nested'].file,path.join(dir,'sub/nested.js'));assert.equal(controllers['sub/nested.js'],controllers['sub/nested']);
});
test('Firestore-style literal Rules watcher still reloads after file edits',{timeout:8000},async t=>{
 const dir=fixture(t);const file=path.join(dir,'規則 (local).rules');fs.writeFileSync(file,'first');
 const watcher=cli('chokidar').watch(file,{persistent:true,ignoreInitial:true});t.after(()=>watcher.close());
 await once(watcher,'ready');
 // Chokidar 4 reports ready in nextTick; let the native watcher start before
 // simulating a user save on a subsequent event-loop turn.
 await delay(0);
 const changed=once(watcher,'change');fs.writeFileSync(file,'second');
 const [updated]=await changed;assert.equal(updated,file);assert.equal(fs.readFileSync(updated,'utf8'),'second');
});
