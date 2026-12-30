"""Packaging checks use only copies of notices and inert bundles."""
import io
from pathlib import Path
import plistlib
import runpy
import shutil
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[2]
licenses = runpy.run_path(str(ROOT/'scripts/security-app-licenses.py'))
APP = licenses['APP']
HELPER = licenses['HELPER']


class AppLicenses(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.app = self.root/'Test.app'
        self.contents = self.app/'Contents'
        files = set(licenses['MAIN'].values()) | set(licenses['DESKTOP'].values())
        for item in files | set(licenses['LOCKED_INPUTS']) | {licenses['LOCK']}:
            dest = self.root/item
            dest.parent.mkdir(exist_ok=True,parents=True)
            shutil.copyfile(ROOT/item,dest)
        for name, src in licenses['MAIN'].items():
            if not name.startswith(APP):
                path = self.contents/name
                path.parent.mkdir(exist_ok=True,parents=True)
                shutil.copyfile(ROOT/src,path)
        (self.contents/'Info.plist').write_bytes(plistlib.dumps({}))

    def test_build_and_recheck(self):
        licenses['bundle'](self.root,self.app,install=True)
        licenses['bundle'](self.root,self.app)
        for file in ('MyTerm','Sparkle','libsodium','swift-sodium'):
            path = self.contents/APP/(file+'.txt')
            original = path.read_bytes()
            path.write_bytes(original+b' ')
            with self.assertRaises(ValueError):
                licenses['bundle'](self.root,self.app)
            path.unlink()
            with self.assertRaises(ValueError):
                licenses['bundle'](self.root,self.app)
            path.write_bytes(original)
        self.assertFalse((self.contents/HELPER).exists())

    def test_source_change_redirect_and_extra_notice(self):
        licenses['bundle'](self.root,self.app,install=True)
        extra=self.contents/APP/'unlisted.txt'
        extra.write_bytes(b'unknown')
        with self.assertRaises(ValueError):
            licenses['bundle'](self.root,self.app)
        extra.unlink()
        license_path=self.contents/APP/'Sparkle.txt'
        license_path.unlink()
        source=self.root/'Licenses/Sparkle.txt'
        license_path.symlink_to(source)
        with self.assertRaises(ValueError):
            licenses['bundle'](self.root,self.app)
        source.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError,'review required'):
            licenses['expected'](self.root,True)

    def test_native_bundle_and_zip(self):
        files=licenses['expected'](self.root,True)
        source=(ROOT/'Native/RDP/package.py').read_text()
        # The static credits are produced by the native packaging recipe.
        credits=source.split("(notices/'Components.txt').write_text("+3*'"',1)[1].split(3*'"',1)[0]
        files[licenses['CREDITS']]=credits.encode()
        (self.contents/'Info.plist').write_bytes(plistlib.dumps({'MyTermNativeRDP':True}))
        for name,data in files.items():
            if name.startswith(HELPER):
                f=self.contents/name
                f.parent.mkdir(parents=True,exist_ok=True)
                f.write_bytes(data)
        licenses['bundle'](self.root,self.app,install=True)

        def pack(rows, link=None):
            data=io.BytesIO()
            with zipfile.ZipFile(data,'w') as z:
                for name,content in rows.items():
                    item=zipfile.ZipInfo('MyTerm.app/Contents/'+name)
                    item.external_attr=(0o120777 if name==link else 0o100644)<<16
                    z.writestr(item,content)
            return data.getvalue()

        verify=licenses['verify_archive']
        verify(self.root,pack(files),True)
        notice=HELPER+'MyTerm-Changes.txt'
        historical=pack({**files,notice:b'previous signed notice'})
        with self.assertRaises(ValueError):
            verify(self.root,historical,True)
        pins={'ARCHIVED_ZIP_SHA256':licenses['sha'](historical),
              'ARCHIVED_CHANGES_SHA256':licenses['sha'](b'previous signed notice')}
        with patch.dict(verify.__globals__,pins):
            verify(self.root,historical,True)
            # A different ZIP carrying identical old notices must fail.
            with self.assertRaises(ValueError):
                verify(self.root,historical+b'changed',True)
            with patch.dict(verify.__globals__,{'ARCHIVED_CHANGES_SHA256':'0'*64}):
                with self.assertRaisesRegex(ValueError,'changed archived RDP notice'):
                    verify(self.root,historical,True)
            with self.assertRaises(ValueError):
                verify(self.root,historical,False)
        with self.assertRaises(ValueError):
            verify(self.root,pack(files),False)
        name=HELPER+'FreeRDP-WinPR.txt'
        for archive in [pack({k:v for k,v in files.items() if k!=name}),
                        pack({**files,name:b'changed'}),pack(files,name),
                        pack({**files,APP+'extra.txt':b'unlisted'}),
                        pack({**files,APP+'./Sparkle.txt':b'ambiguous'}),
                        pack({**files,APP[:-1]:b'link'},APP[:-1])]:
            with self.assertRaises(ValueError):
                verify(self.root,archive,True)
        (self.contents/name).write_bytes(b'changed')
        with self.assertRaises(ValueError):
            licenses['bundle'](self.root,self.app)
