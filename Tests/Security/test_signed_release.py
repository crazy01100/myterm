import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import runpy
import xml.etree.ElementTree as ET
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('verify_release', ROOT/'scripts/verify-signed-release.py')
v = importlib.util.module_from_spec(spec); spec.loader.exec_module(v)


def add_license_fixture(archive, substitute=None, native=False):
    licenses=runpy.run_path(str(ROOT/'scripts/security-app-licenses.py'))
    entries = licenses['expected'](ROOT,native)
    if native:
        # The manifest pins the digest of the credits produced by the desktop recipe.
        source = (ROOT/'Native/RDP/package.py').read_text()
        credits = source.split("(notices/'Components.txt').write_text("+3*'"',1)[1].split(3*'"',1)[0]
        entries[licenses['CREDITS']] = credits.encode()
    for name,data in entries.items():
        info=zipfile.ZipInfo('MyTerm.app/Contents/'+name)
        info.external_attr=0o100644<<16
        archive.writestr(info,data if name!=substitute else b'changed')


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.assets=self.root/'assets';self.assets.mkdir()
        self.key=Ed25519PrivateKey.generate()
        self.pub=base64.b64encode(self.key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)).decode()
        self.version='9.9.9';self.build='999';self.archive='MyTerm-9.9.9-build-999-arm64.zip'
        self.commit='a'*40
        self.dependencies=[{'name':'https://github.com/sparkle-project/Sparkle','version':'2.9.6'}]
        self.make()

    def sig(self,data):return base64.b64encode(self.key.sign(data)).decode()
    def make(self):
        if self.version.startswith('1.'):
            (self.assets/self.archive).write_bytes(b'inert archive fixture')
        else:
            with zipfile.ZipFile(self.assets/self.archive,'w') as archive:
                add_license_fixture(archive,getattr(self,'substitute',None))
        (self.assets/'release-notes.html').write_bytes(b'<html>Fixture</html>')
        root=ET.Element('rss');item=ET.SubElement(ET.SubElement(root,'channel'),'item')
        for name,value in [('shortVersionString',self.version),('version',self.build),('minimumSystemVersion',getattr(self,'floor','27.0')),('hardwareRequirements','arm64')]:ET.SubElement(item,v.SP+name).text=value
        data=(self.assets/self.archive).read_bytes()
        ET.SubElement(item,'enclosure',{'url':'https://updates.example.test/downloads/'+self.archive,'length':str(len(data)),v.SP+'edSignature':self.sig(data)})
        data=(self.assets/'release-notes.html').read_bytes()
        ET.SubElement(item,v.SP+'releaseNotesLink',{'length':str(len(data)),v.SP+'edSignature':self.sig(data)}).text=f'https://updates.example.test/releases/{self.version}.html'
        ET.SubElement(item,v.MT+'sourceCommit').text=self.commit
        ET.SubElement(item,v.MT+'dependencies').text=json.dumps(self.dependencies)
        self.content=ET.tostring(root,encoding='utf-8',xml_declaration=True)
        self.sign_feed()

    def sign_feed(self):
        (self.assets/'appcast.xml').write_bytes(self.content+v.PREFIX+f'edSignature: {self.sig(self.content)}\nlength: {len(self.content)}\n-->\n'.encode())
        self.hashes()

    def hashes(self):
        manifest={'schemaVersion':1,'product':'MyTerm','version':self.version,'build':self.build,'tag':'v'+self.version,'archive':self.archive,'downloadURL':'https://updates.example.test/downloads/'+self.archive,'commit':self.commit,'dependencies':self.dependencies}
        for name,field in [(self.archive,'archiveSHA256'),('appcast.xml','appcastSHA256'),('release-notes.html','releaseNotesSHA256')]:manifest[field]=hashlib.sha256((self.assets/name).read_bytes()).hexdigest()
        (self.assets/'release-manifest.json').write_text(json.dumps(manifest))
        self.checksums()

    def checksums(self):
        (self.assets/'CHECKSUMS.txt').write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.name+'\n' for p in self.assets.iterdir() if p.name!='CHECKSUMS.txt'))

    def verify(self,**kw):return v.verify(self.assets,kw.get('key',self.pub),self.version,kw.get('base','https://updates.example.test'),self.build,kw.get('commit',self.commit))
    def reject(self,**kw):
        with self.assertRaises((ValueError,v.InvalidSignature,ET.ParseError)):self.verify(**kw)

    def test_valid(self):self.assertEqual(self.verify()['build'],'999')
    def test_valid_signature_cannot_replace_a_license(self):
        self.substitute='Resources/Licenses/Sparkle.txt'
        self.make()
        with self.assertRaisesRegex(ValueError,'App licenses'):
            self.verify()
    def test_minimum_matches_the_release_generation(self):
        self.floor='26.0'
        self.make()
        self.reject()
        self.version='1.12.0'
        self.archive='MyTerm-1.12.0-build-999-arm64.zip'
        self.assets=Path(self.tmp.name)/'historical'
        self.assets.mkdir()
        self.make()
        self.assertEqual(self.verify()['version'],self.version)
        self.floor='27.0'
        self.make()
        self.reject()

    def test_namespaced_and_dual_notes_lengths(self):
        for legacy in [False, True]:
            root=ET.fromstring(self.content);note=root.find('./channel/item/'+v.SP+'releaseNotesLink')
            note.set(v.SP+'length',str(len((self.assets/'release-notes.html').read_bytes())))
            if not legacy:note.attrib.pop('length',None)
            else:note.set('length',note.get(v.SP+'length'))
            self.content=ET.tostring(root);self.sign_feed()
            self.assertEqual(self.verify()['version'],self.version)

    def test_conflicting_or_missing_notes_lengths_rejected(self):
        original=self.content
        for attrs in [{'length':'1',v.SP+'length':'20'},{'length':'20',v.SP+'length':'1'},{}]:
            root=ET.fromstring(original);note=root.find('./channel/item/'+v.SP+'releaseNotesLink')
            note.attrib.pop('length',None);note.attrib.pop(v.SP+'length',None)
            note.attrib.update(attrs)
            self.content=ET.tostring(root);self.sign_feed();self.reject()

    def prepare_binder(self):
        # Run the real binder/inventory against an isolated resolved-source fixture,
        # so a clean CI checkout does not need the developer's Swift build cache.
        project=self.root/'project';scripts=project/'scripts';scripts.mkdir(parents=True)
        for name in ['bind-release-metadata.py','dependency-inventory.py','security-rdp.py']:
            shutil.copyfile(ROOT/'scripts'/name,scripts/name)
        revision='b'*40
        (project/'Package.resolved').write_text(json.dumps({'pins':[{
            'identity':'swift-sodium','location':'https://example.test/swift-sodium.git',
            'state':{'version':'1.0.0','revision':revision}}]}))
        vendor=project/'Vendor/SwiftTerm';vendor.mkdir(parents=True)
        (vendor/'UPSTREAM.md').write_text('Revision: `'+revision+'`')
        config=project/'Config/Security';config.mkdir(parents=True)
        (config/'native-components.json').write_text(json.dumps({'libsodium':{
            'swiftSodiumRevision':revision,'version':'1.0.0'}}))
        from rdp_fixture import copy_sources
        copy_sources(project)
        header=project/'.build/checkouts/swift-sodium/Clibsodium.xcframework/macos-arm64_arm64e_x86_64/Headers/Clibsodium/sodium/version.h'
        header.parent.mkdir(parents=True)
        header.write_text('#define SODIUM_VERSION_STRING "1.0.0"\n')
        return scripts/'bind-release-metadata.py'

    def stage_binder(self, **overrides):
        info = dict(CFBundleIdentifier='tw.local.MySSHClient', CFBundleExecutable='MySSHClient',
                    CFBundleShortVersionString=self.version, CFBundleVersion=self.build,
                    LSMinimumSystemVersion='27.0')
        info.update(overrides)
        path = self.assets/self.archive
        with zipfile.ZipFile(path, 'w') as z:
            add_license_fixture(z, native=True)
            for name, data in [('Info.plist', plistlib.dumps(info)), ('MacOS/MySSHClient', b'test-binary')]:
                entry = zipfile.ZipInfo('MyTerm.app/Contents/'+name)
                entry.external_attr = 0o100755 << 16
                z.writestr(entry, data)
        item = ET.fromstring(self.content).find('./channel/item')
        item.remove(item.find(v.SP+'hardwareRequirements'))
        item.find('enclosure').attrib.update({'length':str(path.stat().st_size),
                                             v.SP+'edSignature':self.sig(path.read_bytes())})
        return item

    def bind(self, item, arch='arm64'):
        if not hasattr(self, 'binder'):
            self.binder = self.prepare_binder()
        root = ET.Element('rss')
        ET.SubElement(root,'channel').append(item)
        feed = self.assets/'unsigned.xml'
        feed.write_bytes(ET.tostring(root))
        notes = self.assets/'release-notes.html'
        args = [str(self.binder), '--feed',str(feed),'--notes',str(notes),'--signature',self.sig(notes.read_bytes()),
                '--base-url','https://updates.example.test','--version',self.version,'--commit',self.commit]
        def lipo(command, **kwargs):
            self.assertEqual(command[:2], ['/usr/bin/lipo', '-archs'])
            self.assertEqual(Path(command[2]).read_bytes(), b'test-binary')
            if arch is None:
                raise subprocess.CalledProcessError(1,command)
            return arch+'\n'
        # Only the macOS architecture reader is substituted on the CI fixture.
        with patch('sys.argv', args), patch('subprocess.check_output', side_effect=lipo):
            runpy.run_path(args[0], run_name='__main__')
        return feed

    def test_binder_emits_equal_old_and_new_notes_lengths(self):
        item = self.stage_binder()
        ET.SubElement(item,v.SP+'hardwareRequirements').text = 'arm64'
        feed = self.bind(item)
        self.assertEqual([n.text for n in ET.parse(feed).findall('./channel/item/'+v.SP+'hardwareRequirements')], ['arm64'])
        notes=self.assets/'release-notes.html'
        node=ET.parse(feed).find('./channel/item/'+v.SP+'releaseNotesLink')
        self.assertEqual(node.get('length'),str(notes.stat().st_size))
        self.assertEqual(node.get(v.SP+'length'),node.get('length'))
        dependencies=json.loads(ET.parse(feed).find('./channel/item/'+v.MT+'dependencies').text)
        self.assertEqual(len(dependencies),10)
        self.assertEqual({x['rdpComponent'] for x in dependencies if 'rdpComponent' in x},
                         {'FreeRDP','WinPR','OpenSSL','SDL3','SDL3_ttf','FreeType','Open Sans'})
        self.assertIn({'ecosystem':'native','name':'https://github.com/jedisct1/libsodium','version':'1.0.0'},dependencies)

    def test_binder_restores_omitted_hardware_before_signing(self):
        feed = self.bind(self.stage_binder())
        self.content = feed.read_bytes()
        feed.unlink()
        item = ET.fromstring(self.content).find('./channel/item')
        self.assertEqual([n.text for n in item.findall(v.SP+'hardwareRequirements')], ['arm64'])
        self.dependencies = json.loads(item.findtext(v.MT+'dependencies'))
        self.sign_feed()
        self.assertEqual(self.verify()['build'], self.build)

    def test_binder_rejects_ambiguous_or_wrong_hardware(self):
        for values in [('x86_64',), ('arm64','arm64'), ('',)]:
            with self.subTest(values=values):
                item = self.stage_binder()
                for value in values:
                    ET.SubElement(item,v.SP+'hardwareRequirements').text = value
                with self.assertRaisesRegex(ValueError, 'hardwareRequirements'):
                    self.bind(item)

    def test_binder_requires_matching_archive(self):
        for field in ['CFBundleVersion', 'CFBundleShortVersionString', 'LSMinimumSystemVersion',
                      'CFBundleExecutable', 'CFBundleIdentifier']:
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'identity'):
                self.bind(self.stage_binder(**{field:'wrong'}))
        item = self.stage_binder()
        for arch in ('x86_64', 'arm64 x86_64', ''):
            with self.subTest(arch=arch), self.assertRaisesRegex(ValueError, 'architecture'):
                self.bind(item, arch)
        with self.assertRaises(subprocess.CalledProcessError):
            self.bind(item, None)
        (self.assets/self.archive).unlink()
        with self.assertRaisesRegex(ValueError, 'archive'):
            self.bind(item)

    def test_binder_requires_single_matching_enclosure(self):
        for field, value in [('url','https://updates.example.test/other.zip'), ('length','0')]:
            item = self.stage_binder()
            item.find('enclosure').set(field, value)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'archive'):
                self.bind(item)
        item = self.stage_binder()
        ET.SubElement(item, 'enclosure')
        with self.assertRaisesRegex(ValueError, 'enclosure'):
            self.bind(item)

    def test_binder_never_repairs_legacy_or_mismatched_feed(self):
        for name, value in [('minimumSystemVersion','26.0'), ('version','0'), ('shortVersionString','1.12.0')]:
            item = self.stage_binder()
            item.find(v.SP+name).text = value
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.bind(item)
        self.version = '1.12.0'
        item = self.stage_binder()
        item.find(v.SP+'minimumSystemVersion').text = '26.0'
        with self.assertRaisesRegex(ValueError, 'hardwareRequirements'):
            self.bind(item)

    def test_signed_missing_wrong_or_duplicate_hardware_still_rejected(self):
        original = self.content
        for values in [(), ('x86_64',), ('arm64','arm64')]:
            tree = ET.fromstring(original)
            item = tree.find('./channel/item')
            item.remove(item.find(v.SP+'hardwareRequirements'))
            for value in values:
                ET.SubElement(item,v.SP+'hardwareRequirements').text = value
            self.content = ET.tostring(tree)
            self.sign_feed()
            self.reject()
    def test_wrong_key(self):self.reject(key=base64.b64encode(b'x'*32).decode())
    def test_changed_archive_even_with_updated_hashes(self):
        (self.assets/self.archive).write_bytes(b'inert archive fixturE');self.hashes();self.reject()
    def test_changed_notes_even_with_updated_hashes(self):
        (self.assets/'release-notes.html').write_bytes(b'<html>Changed</html>');self.hashes();self.reject()
    def test_changed_feed(self):
        p=self.assets/'appcast.xml';p.write_bytes(p.read_bytes().replace(b'9.9.9',b'9.9.8'));self.hashes();self.reject()
    def test_trailing_xml(self):
        p=self.assets/'appcast.xml';p.write_bytes(p.read_bytes()+b'<item/>');self.hashes();self.reject()
    def test_duplicate_signature_block(self):
        p=self.assets/'appcast.xml';p.write_bytes(p.read_bytes()+v.PREFIX+b'-->');self.hashes();self.reject()
    def test_missing_manifest(self):
        (self.assets/'release-manifest.json').unlink();self.reject()
    def test_wrong_manifest_commit(self):
        p=self.assets/'release-manifest.json';d=json.loads(p.read_text());d['commit']='b'*40;p.write_text(json.dumps(d));self.checksums();self.reject()
    def test_wrong_expected_commit(self):self.reject(commit='b'*40)
    def test_wrong_base_url(self):self.reject(base='https://attacker.example.test')
    def test_unsafe_checksum(self):
        p=self.assets/'CHECKSUMS.txt';p.write_text(p.read_text()+'0'*64+'  ../../private\n');self.reject()
    def test_duplicate_item_signed(self):
        root=ET.fromstring(self.content);channel=root.find('channel');channel.append(ET.fromstring(ET.tostring(channel.find('item'))));self.content=ET.tostring(root);self.sign_feed();self.reject()
    def test_symlink_asset(self):
        p=self.assets/self.archive;outside=self.root/'outside';p.rename(outside);p.symlink_to(outside);self.reject()
    def test_length_and_signature_encoding(self):
        p=self.assets/'appcast.xml';data=p.read_bytes();p.write_bytes(data.replace(b'length: ',b'length: 1'));self.hashes();self.reject()
        p.write_bytes(data.replace(b'edSignature: ',b'edSignature: ?'));self.hashes();self.reject()
    @unittest.skipUnless(os.environ.get('SPARKLE_SIGN_UPDATE'), 'Official Sparkle tool only available on macOS')
    def test_official_sparkle_feed_signing(self):
        seed=self.key.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption())
        path=self.root/'ephemeral-test-seed';path.write_bytes(base64.b64encode(seed));path.chmod(0o600)
        feed=self.assets/'appcast.xml';feed.write_bytes(self.content)
        subprocess.run([os.environ['SPARKLE_SIGN_UPDATE'],'--ed-key-file',str(path),str(feed)],check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.hashes();self.assertEqual(self.verify()['commit'],self.commit)

if __name__=='__main__':unittest.main()
