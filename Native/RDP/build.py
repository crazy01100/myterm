"""Verify pinned archives and apply reviewed diffs before an offline arm64 build."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WORK = ROOT / '.build/rdp-release'
CACHE = WORK / 'cache'
LOCK = json.loads((HERE / 'manifest.json').read_text())


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def regular(path):
    require(path.resolve() == path and path.is_file(), f'Invalid input {path.name}')
    return path


def inputs():
    return {str(p.relative_to(HERE)): digest(regular(p)) for p in sorted(HERE.rglob('*'))
            if not p.is_dir() and (p.relative_to(HERE).parts[0] in ('patches','recipe')
                                   or p.name in ('manifest.json','patches.json','build.py','guest.sb','MyTerm-Changes.txt'))}


def archives(fetch=False):
    require(CACHE.resolve() == CACHE, 'redirected archive directory')
    CACHE.mkdir(parents=True, exist_ok=True)
    for row in LOCK['sources'].values():
        name = row['archive']
        require(Path(name).name == name and row['url'].endswith('/' + name), 'bad archive name')
        path = CACHE / name
        if fetch and not path.exists():
            with tempfile.TemporaryDirectory(dir=CACHE) as folder:
                temp = Path(folder) / name
                subprocess.run(['/usr/bin/curl', '--fail', '--location', '--proto', '=https',
                                '--proto-redir', '=https', '--max-filesize', str(row['bytes']),
                                '--max-time', '420', '-o', temp, row['url']], check=True)
                require(digest(temp) == row['sha256'], f'Upstream digest mismatch: {name}')
                temp.rename(path)
        require(regular(path).stat().st_size == row['bytes'] and digest(path) == row['sha256'],
                f'Archive mismatch: {name}')


def unpack(row, target):
    path = CACHE / row['archive']
    folder = path.name.split('.tar.')[0]
    with tarfile.open(regular(path)) as tar:
        members = tar.getmembers()
        require(len(members) < 50000 and sum(m.size for m in members) < 650000000, 'archive size')
        for m in members:
            key = Path(m.name)
            require(key.parts and key.parts[0] == folder and '..' not in key.parts
                    and (m.isfile() or m.isdir() or m.issym() or m.islnk()), 'invalid archive entry')
        tar.extractall(target, filter='data')
    return target / folder


def patch(base):
    index = json.loads((HERE/'patches.json').read_text())
    expected = {v['file'] for v in index.values()}
    actual = {str(p.relative_to(HERE)) for p in (HERE/'patches').rglob('*') if p.is_file()}
    require(expected == actual and len(index) == len(actual) == 32, 'incomplete patch set')
    for key, row in index.items():
        require(key.startswith('client/SDL/SDL3/') and '..' not in Path(key).parts, 'patch target')
        source = base / key
        patch_file = regular(HERE / row['file'])
        require(digest(patch_file) == row['patchSHA256'], 'modified patch')
        require(source.resolve() == source and not source.is_symlink(), 'redirected target')
        if row['source']:
            require(digest(regular(source)) == row['source'], 'upstream mismatch: ' + key)
        else:
            require(not source.exists(), 'unexpected upstream file')
        subprocess.run(['/usr/bin/patch', '--batch', '--fuzz=0', '-p1', '-i', patch_file],
                       cwd=base, check=True, stdout=subprocess.DEVNULL)
        require(digest(regular(source)) == row['sha256'], 'patched content mismatch: ' + key)
    require(digest(regular(base/'resources/font/OpenSans-VariableFont_wdth,wght.ttf')) ==
            LOCK['fontSHA256'], 'Open Sans mismatch')


def output(work, name):
    # CMake's SONAME links must stay beside the real versioned library.
    path = work / name
    resolved = path.resolve(strict=True)
    require(path.parent == resolved.parent and resolved.is_relative_to(work), 'non-local output')
    if path.is_symlink():
        require(name.endswith('.dylib') and path.readlink() == Path(resolved.name), 'invalid SONAME')
    return regular(resolved)


def apple_tools():
    """Use one selected developer directory, independent of caller PATH and tool overrides."""
    env = {'PATH': '/usr/bin:/bin'}
    developer = Path(subprocess.check_output(['/usr/bin/xcode-select', '-p'], text=True, env=env).strip())
    require(developer.is_absolute() and developer.is_dir(), 'invalid developer directory')
    developer = developer.resolve(strict=True)
    env = dict(env, DEVELOPER_DIR=str(developer))

    def locate(*args):
        command = ['/usr/bin/xcrun', '--sdk', 'macosx', *args]
        path = Path(subprocess.check_output(command, text=True, env=env).strip())
        require(path.is_relative_to(developer) and '..' not in path.parts and ':' not in str(path)
                and path.resolve(strict=True).is_relative_to(developer),
                f'outside selected developer directory: {args[-1]}')
        return path

    sdk = locate('--show-sdk-path')
    require(sdk.is_dir(), 'missing macOS SDK')
    tools = {}
    for key, name in [('CC', 'clang'), ('CXX', 'clang++'), ('MAKE', 'make'),
                      ('AR', 'ar'), ('RANLIB', 'ranlib')]:
        path = locate('--find', name)
        require(path.name == name and path.is_file() and os.access(path, os.X_OK),
                f'invalid developer tool: {name}')
        # Preserve the invocation name, e.g. ranlib can be a link to libtool.
        tools[key] = str(path)
    return sdk, tools


def compile_client(label):
    require(re.fullmatch('[a-z][a-z0-9-]{0,31}', label) and label != 'cache', 'unsafe build name')
    sdk, tools = apple_tools()
    archives()
    snapshot = inputs()
    work = WORK / label
    require(work.resolve() == work, 'redirected work directory')
    work.mkdir(mode=0o700)
    for folder in ('home','tmp','third','tools'):
        (work / folder).mkdir()
    for name, row in LOCK['sources'].items():
        target = work if name in ('FreeRDP','OpenSSL') else work / ('tools' if name == 'CMake' else 'third')
        path = unpack(row, target)
        if name == 'FreeRDP':
            patch(path)
        if name == 'CMake':
            cmake = path / 'CMake.app'
    subprocess.run(['/usr/bin/codesign','--verify','--deep','--strict',
                    '-R=anchor apple generic and certificate leaf[subject.OU] = "W38PE5Y733" and identifier "org.cmake.cmake"',
                    cmake], check=True)
    for f in (HERE/'recipe').iterdir():
        shutil.copyfile(regular(f), work/f.name)
    (work/'private-paths.cmake').write_text('add_compile_options("-ffile-prefix-map=\x24{CMAKE_CURRENT_LIST_DIR}=.")\n')
    env = dict(HOME=str(work/'home'), TMPDIR=str(work/'tmp'), CLANG_MODULE_CACHE_PATH=str(work/'tmp/modules'),
               LANG='C', LC_ALL='C', PATH=str(Path(tools['CC']).parent)+':/usr/bin:/bin:/usr/sbin:/sbin',
               SDKROOT=str(sdk), MACOSX_DEPLOYMENT_TARGET=LOCK['minimum'],
               ZERO_AR_DATE='1', SOURCE_DATE_EPOCH='1704067200', TZ='UTC', **tools)
    print('Verified archives, font, CMake and 32 direct patches. Starting offline build.',flush=True)
    subprocess.run(['/usr/bin/sandbox-exec','-D','WORK='+str(work),'-D','TOOLS='+str(work/'tools'),
                    '-f',work/'offline.sb','/bin/bash',
                    work/'build.sh',work,cmake/'Contents/bin/cmake'],cwd=work,env=env,check=True)
    for name in ('ssl-block','font-block','block'):
        require(re.search('Operation not permitted|Permission denied',(work/(name+'.log')).read_text()),
                'network isolation not verified')
    require(inputs() == snapshot,'build inputs changed')
    outputs = ['tls/libssl.a','tls/libcrypto.a','prefix/lib/libSDL3.0.dylib','prefix/lib/libSDL3_ttf.0.dylib',
               'prefix/lib/libfreetype.a','desktop/client/SDL/SDL3/sdl-freerdp','desktop/libfreerdp/libfreerdp3.3.dylib',
               'desktop/winpr/libwinpr/libwinpr3.3.dylib','desktop/client/common/libfreerdp-client3.3.dylib']
    options = {}
    required = {'WITH_SERVER':'OFF', 'WITH_KRB5':'OFF', 'WITH_RDPEUDP':'OFF',
                'WITH_GSM':'OFF', 'WITH_CLIENT_SDL3':'ON', 'CHANNEL_DRIVE_CLIENT':'OFF',
                'WITH_APPLE_VIDEOTOOLBOX':'ON', 'WITH_FFMPEG':'OFF',
                'CHANNEL_CLIPRDR_CLIENT':'ON', 'WITH_CLIPRDR_FILE_APPLE':'OFF', 'WITH_FUSE':'OFF',
                'CHANNEL_DISP_CLIENT':'ON', 'CHANNEL_DRDYNVC_CLIENT':'ON'}
    for line in (work/'desktop/CMakeCache.txt').read_text().splitlines():
        m = re.fullmatch(r'([A-Z_0-9]+):[A-Z]+=(ON|OFF)',line)
        if m and m[1] in required:
            options[m[1]]=m[2]
    require(options==required,'unexpected native features')
    report = dict(inputs=snapshot, features=options, sdk=Path(sdk).name, networkBlocked=True,
                  outputs={f:digest(output(work,f)) for f in outputs})
    (work/'receipt.json').write_text(json.dumps(report,indent=2)+'\n')


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', help='fetch, verify, or a new build directory name')
    label = parser.parse_args().action
    if label in ('fetch','verify'):
        archives(fetch=label=='fetch')
    else:
        compile_client(label)
