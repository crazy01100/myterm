"""Native desktop evidence tests. No downloads, credentials or active network peers."""
import copy
import datetime as dt
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from rdp_fixture import copy_sources, native, with_rdp


class AppleToolTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.dev = self.root / 'Developer'
        self.sdk = self.dev / 'SDKs/MacOSX.sdk'
        self.sdk.mkdir(parents=True)
        self.bin = self.dev / 'usr/bin'
        self.bin.mkdir(parents=True)
        self.paths = {}
        for name in ('clang', 'make', 'ar', 'libtool'):
            path = self.bin / name
            path.touch(mode=0o700)
            self.paths[name] = path
        for name, target in [('clang++', 'clang'), ('ranlib', 'libtool')]:
            self.paths[name] = self.bin / name
            self.paths[name].symlink_to(target)
        self.locate = runpy.run_path(str(native.ROOT/'Native/RDP/build.py'))['apple_tools']

    def lookup(self, command, *, text, env):
        if command == ['/usr/bin/xcode-select', '-p']:
            self.assertEqual(env, {'PATH': '/usr/bin:/bin'})
            return str(self.dev)
        self.assertEqual(command[:3], ['/usr/bin/xcrun', '--sdk', 'macosx'])
        self.assertEqual(env, {'PATH': '/usr/bin:/bin', 'DEVELOPER_DIR': str(self.dev)})
        if command[3:] == ['--show-sdk-path']:
            return str(self.sdk)
        self.assertEqual(command[3], '--find')
        return str(self.paths[command[4]])

    def test_command_line_tools_and_separate_xcode_make(self):
        with patch.dict(os.environ, PATH='/untrusted', MAKE='/wrong', DEVELOPER_DIR='/wrong'), \
             patch.object(subprocess, 'check_output', side_effect=self.lookup):
            for split in (False, True):
                if split:
                    toolchain = self.dev / 'Toolchains/XcodeDefault.xctoolchain/usr/bin'
                    toolchain.mkdir(parents=True)
                    for name in ('clang', 'clang++', 'ar', 'ranlib', 'libtool'):
                        self.paths[name] = self.paths[name].rename(toolchain / name)
                sdk, tools = self.locate()
                self.assertEqual(sdk, self.sdk)
                names = dict(CC='clang', CXX='clang++', MAKE='make', AR='ar', RANLIB='ranlib')
                self.assertEqual(tools, {key: str(self.paths[name]) for key, name in names.items()})

    def test_missing_non_executable_or_redirected_tool_stops_build(self):
        path = self.paths['make']
        with patch.object(subprocess, 'check_output', side_effect=self.lookup):
            path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, 'invalid developer tool'):
                self.locate()
            path.unlink()
            with self.assertRaises(FileNotFoundError):
                self.locate()
            other = self.root / 'make'
            other.touch(mode=0o700)
            path.symlink_to(other)
            with self.assertRaisesRegex(ValueError, 'outside selected'):
                self.locate()


class DesktopTests(unittest.TestCase):
    def setUp(self):
        self.manifest, self.source_id = native.source()
        self.rows = native.inventory(self.manifest)
        self.now = dt.datetime.now(dt.timezone.utc)

    def test_inventory_keeps_static_and_bundled_resources_distinct(self):
        self.assertEqual({r['rdpComponent'] for r in self.rows}, native.RUNTIME)
        self.assertEqual([r['rdpComponent'] for r in native.inventory(self.manifest, True)], ['CMake'])
        self.assertEqual({r['rdpComponent'] for r in self.rows if r['linkage']=='static'},
                         {'OpenSSL', 'FreeType'})
        self.assertEqual(next(r for r in self.rows if r['linkage']=='font')['resourceSHA256'],
                         self.manifest['fontSHA256'])

    def test_missing_changed_additional_or_redirected_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            copy_sources(root)
            self.assertEqual(native.source(root)[1], self.source_id)
            f = next((root/'Native/RDP/patches').rglob('*.patch'))
            original = f.read_bytes()
            f.unlink()
            with self.assertRaises(ValueError):
                native.source(root)
            f.write_bytes(original+b' ')
            with self.assertRaises(ValueError):
                native.source(root)
            f.write_bytes(original)
            extra = root/'Native/RDP/extra'
            extra.write_bytes(original)
            with self.assertRaises(ValueError):
                native.source(root)
            f.unlink()
            f.symlink_to(extra)
            with self.assertRaises(ValueError):
                native.source(root)

    def test_components_and_receipt_are_required(self):
        report = with_rdp(dict(checkedAt=self.now.isoformat()))
        self.assertEqual(native.validate(report),native.digest(report['rdpCoverage']))
        for key,value in [('checkedAt',(self.now-dt.timedelta(minutes=2)).isoformat()),
                          ('checkedAt',(self.now+dt.timedelta(hours=1)).isoformat()),
                          ('sourceDigest','f'*64),('patches',25),('complete',False),
                          ('inventoryDigest','a'*64),('components',[])]:
            altered=copy.deepcopy(report)
            altered['rdpCoverage']['current-source'][key]=value
            with self.subTest(field=key),self.assertRaises(ValueError):
                native.validate(altered)
        with self.assertRaises(ValueError):
            native.validate(dict(report,releaseTag='v2.0.0'))
        with self.assertRaises(ValueError):
            native.validate(dict(report,rdpCoverage={}))

    def test_branch_tag_coverage_and_all_versions_are_bound(self):
        report=with_rdp(dict(checkedAt=self.now.isoformat()))
        for item in report['rdpCoverage']['current-source']['components']:
            keys=['version','usage','sha256','repository']
            if item['component']=='FreeRDP':
                keys+=['verifiedCommit','branchDigest','kerberosEnabled','branchReview']
            if item['component']=='OpenSSL':
                keys+=['officialCNA']
            for key in keys:
                with self.subTest(item=item['component'],key=key),patch.dict(item,{key:0 if key=='officialCNA' else 'invalid'}):
                    with self.assertRaises(ValueError):
                        native.validate(report)

    def test_partial_delivery_and_drift_fail_before_provider(self):
        for rows in [self.rows[:-1],self.rows+[self.rows[0]],[dict(r,version='1.1.1') for r in self.rows]]:
            with self.assertRaises(ValueError):
                native.scan(rows,'delivery-app',{}, {},self.fail,self.fail,self.fail,None)

    def test_empty_or_repeated_free_rdp_pages_are_incomplete(self):
        for replies in [[],[dict(ghsa_id='same')]*2]:
            with self.assertRaises(ValueError):
                native.scan(self.rows,'current-source',dict(upstreamReleases={'FreeRDP/FreeRDP':{}}),
                            {},lambda _:[],lambda _:replies,self.fail,None)

    def test_unverified_tag_and_missing_branch_notice(self):
        source=self.manifest['sources']['FreeRDP']
        def lookup(path):
            if '/releases?' in path:
                return [dict(tag_name=source['tag'],published_at=None,draft=False,prerelease=False,body='')]
            if '/git/ref/' in path:
                return dict(object=dict(type='tag',sha='b'*40))
            return dict(tag=source['tag'],verification=dict(verified=verified),
                        object=dict(sha=source['commit']))
        for verified,reason in [(False,'not verified'),(True,'missing tracked')]:
            with self.assertRaisesRegex(ValueError,reason):
                native.scan(self.rows,'current-source',dict(upstreamReleases={'FreeRDP/FreeRDP':{}}),
                            {},lookup,lambda _:[dict(ghsa_id='unrelated')],self.fail,None)

    def test_tag_ancestry_never_assumed_from_version(self):
        for status,behind,expected in [('ahead',0,True),('diverged',1,False),('behind',1,False)]:
            outcome=native.compare_fix(lambda _:dict(status=status,behind_by=behind),
                                       'FreeRDP/FreeRDP','b'*40,'3.24.2',{})
            self.assertEqual(outcome,expected)
        self.assertFalse(native.compare_fix(self.fail,'repo','b'*40,'N/A',{}))

    def test_release_announcement_before_ghsa_stays_pending(self):
        ref='GHSA-aaaa-bbbb-cccc'
        def row(tag, text, draft=False):
            return dict(tag_name=tag,body=text,draft=draft,prerelease=False)
        data=[row('3.5.0',''),row('3.10.0',ref+' '+ref),row('3.3.0','GHSA-old1-old2-old3'),
              row('4.0.0','GHSA-1111-2222-3333',True)]
        refs,missing=native.release_references(data,'3.5.0',[])
        self.assertEqual(missing,{ref:'3.10.0'})
        self.assertEqual(refs,{'3.5.0':[],'3.10.0':[ref]})
        self.assertEqual(native.release_references(data,'3.5.0',[dict(ghsa_id=ref)])[1],{})
        with self.assertRaises(ValueError):
            native.release_references(data[1:],'3.5.0',[])

    def test_pending_reference_cannot_disappear_from_findings(self):
        report=with_rdp(dict(checkedAt=self.now.isoformat(),findings=[]))
        item=next(r for r in report['rdpCoverage']['current-source']['components'] if r['component']=='FreeRDP')
        ref='GHSA-aaaa-bbbb-cccc'
        item['releaseReferences'][item['version']]=[ref]
        item['pendingReferences'][ref]=item['version']
        with self.assertRaisesRegex(ValueError,'untracked'):
            native.validate(report)
