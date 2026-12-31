const {test}=require('node:test');
const assert=require('node:assert/strict');
const {createRequire}=require('node:module');
const {spawnSync}=require('node:child_process');
const path=require('node:path');
const local=createRequire(path.resolve(__dirname,'../../package.json'));
const cli=createRequire(local.resolve('firebase-tools/package.json'));
const glob=createRequire(cli.resolve('glob'));
const archiver=createRequire(cli.resolve('archiver'));
const readdir=createRequire(archiver.resolve('readdir-glob'));
const hosting=createRequire(cli.resolve('superstatic'));
const consumers=[cli,glob,readdir,hosting];
const lock=local('./package-lock.json');
const bracePaths=Object.keys(lock.packages).filter(p=>p.endsWith('/brace-expansion')).map(p=>local.resolve('./'+p));
test('Firebase and its schema parser read the same YAML configuration',()=>{
 const parser=createRequire(cli.resolve('@apidevtools/json-schema-ref-parser'));
 const config={name:'本機測試',paths:['data/a','data/b'],enabled:false};
 const yaml=cli('js-yaml');
 assert.equal(cli('js-yaml/package.json').version,'4.3.3');
 assert.equal(parser.resolve('js-yaml'),cli.resolve('js-yaml'));
 assert.deepEqual(parser('js-yaml').load(yaml.dump(config)),config);
});
test('all installed brace branches preserve normal patterns',()=>{
 assert.equal(cli('glob/package.json').version,'15.0.14');
 assert.equal(cli('cross-spawn/package.json').version,'7.1.2');
 const used=new Set(consumers.map(consumer=>{
  assert.equal(consumer('minimatch/package.json').version,consumer===glob?'11.0.31':'11.0.25');
  return createRequire(consumer.resolve('minimatch')).resolve('brace-expansion');
 }));
 assert.deepEqual(new Set(bracePaths),used);
 for(const file of bracePaths){const mod=require(file);const expand=mod.expand||mod;assert.deepEqual(expand('file-{a,b}-{1..2}'),['file-a-1','file-a-2','file-b-1','file-b-2']);}
});
test('brace advisories stay bounded on comma lists, nesting and rewrite input',()=>{
 for(const file of bracePaths){
  const code=`const assert=require('node:assert/strict');const mod=require(process.argv[1]);const expand=mod.expand||mod;
  for(const value of ['{'+ '{a},'.repeat(7000)+'b}', '{{x},'+'a,'.repeat(125000)+'b}', '{'.repeat(8000)+'a,b'+'}'.repeat(8000), '{a},'.repeat(5000)+'b}']) {
   const out=expand(value,{max:2,maxLength:1000000});assert.ok(Array.isArray(out));assert.ok(out.length<=2);
  }`;
  const result=spawnSync(process.execPath,['--max-old-space-size=128','-e',code,file],{encoding:'utf8',timeout:10000});
  assert.equal(result.error,undefined);assert.equal(result.status,0,result.stderr);
 }
});
test('fast-uri normalizes encoded host case consistently',()=>{
 const uri=createRequire(cli.resolve('ajv'))('fast-uri');
 for(const host of ['EXAMPLE.com','%45XAMPLE.com','%65xample.com']){
  assert.equal(uri.parse('https://'+host+'/a').host,'example.com');
  assert.equal(uri.normalize('https://'+host+'/a'),'https://example.com/a');
 }
});
test('actual Firebase configuration validator accepts the repository configuration',()=>{
 const {getValidator}=cli('./lib/firebaseConfigValidate.js');
 const config=local('./firebase.json');const validate=getValidator();
 assert.equal(validate(config),true,JSON.stringify(validate.errors));
});
