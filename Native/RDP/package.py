"""Produce a relocatable, inside-out signed RDP helper and bind it to the App."""
from pathlib import Path as P
import sys, shutil, subprocess as sp, json, plistlib, re, hashlib, os, tempfile

if not __debug__:
    raise RuntimeError("Run with validation enabled")
d = P(__file__).resolve().parent
sys.path.insert(0, str(d))
import build
r = build.ROOT
expected_id = "tw.local.MySSHClient.Desktop"


def locate(contents):
    global c, a, h, bin, lib, res, seal
    c = contents
    a = c / 'Helpers/MyTerm Desktop.app'
    h = a / 'Contents'
    bin = h / 'MacOS/Desktop'
    lib = h / 'Frameworks'
    res = h / 'Resources'
    seal = c / 'Resources/Desktop.json'


def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def run(*args):return sp.check_output(args,text=True,stderr=sp.STDOUT)
def rpaths(f):return re.findall(r'cmd LC_RPATH\s+cmdsize \d+\s+path (.*?) \(offset',run('otool','-l',f))
def deps(f):return [l.strip().split(' (compatibility version')[0] for l in run('otool','-L',f).splitlines()[1:]]
libs=['desktop/client/common/libfreerdp-client3.3.dylib','desktop/libfreerdp/libfreerdp3.3.dylib','desktop/winpr/libwinpr/libwinpr3.3.dylib','prefix/lib/libSDL3.0.dylib','prefix/lib/libSDL3_ttf.0.dylib']
names={P(k).name for k in libs}
def inspect(f):
    assert run('lipo','-archs',f).strip()=='arm64'
    assert not rpaths(f),f
    assert re.findall(r'^\s*minos (\S+)',run('otool','-l',f), re.M) == ['27.0']
    build.regular(f)
    loads=deps(f)
    if f.suffix=='.dylib':
        assert loads[0]=='@rpath/'+f.name
        loads=loads[1:]
    imports=set()
    for path in loads:
        if path.startswith(('/System/Library/','/usr/lib/')):continue
        name=P(path).name
        assert name in names and path==('@loader_path/' if f.suffix=='.dylib' else '@executable_path/../Frameworks/')+name,path
        imports.add(name)
    if f.suffix!='.dylib':assert imports==names
    data=f.read_bytes()
    for text in [b'/Users/',b'/opt/homebrew/',b'.build/rdp-',b'S1Fixture',b'CONTROL stable',b'CURSOR_MATRIX',b'PROBE group']:
        assert text not in data,(text,f)
    run('codesign','--verify','--strict',f)
    return dict(sha256=sha(f),libraries=sorted(imports),architecture='arm64')
def move(src,dst,identity):
    shutil.copyfile(src,dst);dst.chmod(0o755)
    args=[]
    for path in rpaths(dst):
        assert path.startswith(str(w)+'/') or (dst.name=="libSDL3_ttf.0.dylib" and path==str(j/"prefix/lib")),path
        args+=['-delete_rpath',path]
    for path in deps(dst)[int(dst!=bin):]:
        if path.startswith(('/System/Library/','/usr/lib/')): continue
        assert path.startswith('@rpath/') and P(path).name in names
        args+=['-change',path,('@executable_path/../Frameworks/' if dst==bin else '@loader_path/')+P(path).name]
    if args:run('install_name_tool',*args,dst)
    if dst!=bin:run('codesign','--force','--sign',identity,'--timestamp=none',dst)
def assemble(work, stage, number, identity):
    global w, j
    w = j = work
    base = w / 'freerdp-3.35.1'
    locate(stage/'Contents')
    receipt = json.loads(build.regular(w/'receipt.json').read_text())
    assert receipt['inputs'] == build.inputs() and receipt['networkBlocked'] is True
    assert set(receipt['outputs']) == set(libs + ['desktop/client/SDL/SDL3/sdl-freerdp','tls/libssl.a','tls/libcrypto.a','prefix/lib/libfreetype.a'])
    for k, v in receipt['outputs'].items():
        assert sha(build.output(w,k)) == v
    assert re.fullmatch('[1-9][0-9]*',number)
    assert stage.resolve()==stage and not stage.exists()
    for folder in (lib,res,bin.parent,seal.parent):folder.mkdir(parents=True)
    for path in libs:move(build.output(w,path),lib/P(path).name,identity)
    move(w/'desktop/client/SDL/SDL3/sdl-freerdp',bin,identity)
    sb = build.regular(d/'guest.sb')
    shutil.copyfile(sb,res/'guest.sb')
    icon=r/'Resources/AppIcon.icns'
    assert icon.resolve()==icon and sha(icon)=='98377fb58fdca03fad624913bcf50a7b4c6360c375ebfab9b777d9cd13eb115b'
    shutil.copyfile(icon,res/'AppIcon.icns')
    info=dict(CFBundleIconFile='AppIcon',CFBundleExecutable='Desktop',CFBundleName='MyTerm Desktop',CFBundleIdentifier=expected_id,
              CFBundlePackageType='APPL',CFBundleVersion=number,
              CFBundleShortVersionString='3.35.1',NSHighResolutionCapable=True,LSMinimumSystemVersion='27.0',
              NSQuitAlwaysKeepsWindows=False,NSLocalNetworkUsageDescription='MyTerm 使用你選擇的遠端桌面連線。')
    (h/'Info.plist').write_bytes(plistlib.dumps(info))
    licenseFiles={'FreeRDP-WinPR.txt':base/'LICENSE','OpenSSL.txt':w/'openssl-3.5.10/LICENSE.txt',
        'Open-Sans.txt':base/'resources/font/OFL.txt','SDL3.txt':w/'prefix/share/licenses/SDL3/LICENSE.txt',
        'SDL3_ttf.txt':w/'prefix/share/licenses/SDL3_ttf/LICENSE.txt','FreeType.txt':j/'third/freetype-2.15.0/docs/FTL.TXT',
        'FreeType-options.txt':j/'third/freetype-2.15.0/LICENSE.TXT',
        'WinPR-cpufeatures-NOTICE.txt':base/'winpr/libwinpr/sysinfo/cpufeatures/NOTICE'}
    licenseFiles['MyTerm-Changes.txt']=d/'MyTerm-Changes.txt'
    notices=res/'Licenses';notices.mkdir()
    for name,f in licenseFiles.items():
        assert f.stat().st_size>0
        shutil.copyfile(f,notices/name)
    (notices/'Components.txt').write_text("""MyTerm — native RDP desktop component
FreeRDP and WinPR 3.35.1 (Apache-2.0), linked with OpenSSL 3.5.10 (Apache-2.0).
This product includes software developed by the OpenSSL Project for use in the OpenSSL Toolkit.
SDL 3.4.22 and SDL_ttf 3.2.2 (zlib), FreeType 2.15.0 (FreeType License).
Portions of this software are copyright © 2026 The FreeType Project (www.freetype.org). All rights reserved.
Open Sans (SIL Open Font License 1.1). See the original notices in this folder.
This is a modified FreeRDP client, not an upstream release. MyTerm changes include
single-stream and state handling, temporary certificate decisions, input and credential dialogs,
cursor positioning, scaling, keyboard shortcuts, and Metal/software display integration.
The dynamic libraries use bundle-relative load paths and local signatures.
""")
    run('codesign','--force','--sign',identity,'--timestamp=none',a)
    run('codesign','--verify','--deep','--strict',a)
    details=run('codesign','-dvvv','-r-',a)
    sig=re.search('^CDHash=([a-f0-9]{40})$',details,re.M)[1]
    assert ('Signature=adhoc' in details) == (identity == '-')
    proof={f.name:inspect(f) for f in [bin,*sorted(lib.iterdir())]}
    data=dict(inputs=source_id(),features=receipt["features"],cdhash=sig,sha256=sha(bin),build=info['CFBundleVersion'],dependencies={f.name:sha(f) for f in sorted(lib.iterdir())},profile=sha(res/'guest.sb'))
    seal.write_text(json.dumps(data,indent=2)+'\n')
    (stage/'seal.pin').write_text(sha(seal))
    (stage/'evidence.json').write_text(json.dumps(dict(component=info,sha256=sha(seal),binaries=proof,
          licenses={f.name:sha(f) for f in sorted(notices.iterdir())},signature=sig),indent=2)+'\n')
    verify(stage/'Contents',number,sha(seal))


def source_id():
    return hashlib.sha256(json.dumps(build.inputs(),sort_keys=True).encode()).hexdigest()


def verify(contents, number, pin):
    locate(contents)
    assert sha(build.regular(seal)) == pin
    info = plistlib.loads(build.regular(h/'Info.plist').read_bytes())
    assert info['CFBundleIdentifier'] == expected_id and info['CFBundleVersion'] == number
    assert info['CFBundleShortVersionString'] == '3.35.1' and info['LSMinimumSystemVersion'] == '27.0'
    manifest = json.loads(seal.read_text())
    assert manifest['inputs'] == source_id() and manifest['build'] == number
    assert manifest['profile'] == sha(build.regular(res/'guest.sb')) == sha(d/'guest.sb')
    assert manifest['sha256'] == sha(build.regular(bin))
    assert set(manifest['dependencies']) == names == {f.name for f in lib.iterdir()}
    for name, digest in manifest['dependencies'].items():
        assert sha(build.regular(lib/name)) == digest
    for f in [bin, *sorted(lib.iterdir())]:
        inspect(f)
    assert re.fullmatch('[0-9a-f]{40}', manifest['cdhash'])
    run('codesign','--verify','--strict','--deep','-R=cdhash H"'+manifest['cdhash']+'"',a)
    assert len(list((res/'Licenses').iterdir())) == 10
    assert sha(res/'Licenses/MyTerm-Changes.txt') == sha(d/'MyTerm-Changes.txt')


def verify_app(contents, required):
    locate(contents)
    executable = build.regular(c/'MacOS/MySSHClient')
    plist = plistlib.loads((c/'Info.plist').read_bytes())
    section = run('otool','-s','__TEXT','__rdp_seal',executable)
    if 'Contents of (__TEXT,__rdp_seal) section' not in section:
        assert not required and not seal.exists() and not a.exists() and not plist.get('MyTermNativeRDP')
        return
    assert plist.get('MyTermNativeRDP') is True
    # Read section bytes by file offset, independent of otool's word order.
    headers = run('otool','-l',executable)
    offsets = re.findall(r'sectname __rdp_seal\s+segname __TEXT\s+addr \S+\s+size (0x[0-9a-f]+)\s+offset (\d+)',headers)
    (size,offset), = offsets
    assert int(size,16)==64
    with executable.open('rb') as stream:
        stream.seek(int(offset))
        pin = stream.read(64).decode('ascii')
    verify(contents,plist['CFBundleVersion'],pin)
    print('Verified native RDP seal, helper, libraries, profile, provenance and notices.')


if __name__ == '__main__':
    os.umask(0o077)
    if sys.argv[1] == 'verify':
        verify_app(P(sys.argv[2]).absolute()/'Contents',sys.argv[3]=='required')
    elif sys.argv[1] == 'stage':
        number, identity = sys.argv[2:]
        assert re.fullmatch('[1-9][0-9]*',number)
        build.archives()
        stage = build.WORK / ('stage-'+number)
        assert not stage.exists() and stage.resolve()==stage
        # Always build from locked inputs. Never adopt arbitrary compiled output.
        with tempfile.TemporaryDirectory(dir=build.WORK) as tmp:
            label = 'build-'+os.urandom(10).hex()
            work = build.WORK / label
            build.compile_client(label)
            assemble(work,stage,number,identity)
            shutil.copyfile(work/'receipt.json',stage/'receipt.json')
            work.rename(P(tmp)/'compiled')
    else:
        raise SystemExit('Expected stage or verify')
