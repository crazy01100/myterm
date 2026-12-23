"""Metadata/ordering fixtures only; no compromised certificates or attack inputs."""
import ast
import copy
from email.message import Message
import http.client
import ssl
from types import SimpleNamespace
import urllib.request
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

ROOT=Path(__file__).resolve().parents[2]
def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/f'{name}.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
p=load('python-toolchain')
a=load('security-audit')

class ResponseGuardTests(unittest.TestCase):
    """Synthetic header objects and an in-memory opener, never a network server."""

    def response(self, headers=(), *, status=200, length=None, chunked=False):
        msg = Message()
        for key, value in headers:
            msg[key] = value
        return SimpleNamespace(headers=msg, status=status, code=status, length=length,
                               version=11, chunked=chunked, msg='fixture', info=lambda:msg,
                               read=Mock(return_value=b''), close=Mock())

    def test_normal_lengths_chunked_and_close_delimited(self):
        for response in (self.response(), self.response([('Content-Length', '0')], length=0),
                         self.response([('content-length', '  004\t')], length=4),
                         self.response([('Transfer-Encoding', 'chunked')], chunked=True)):
            self.assertIs(p.ResponseGuard().https_response(None, response),response)
            response.read.assert_not_called()
            response.close.assert_not_called()

    def test_reject_bad_headers_before_consumption(self):
        for values in (['2','2'], ['1','2'], ['1, 1'], [''], ['+2'], ['-1'], ['2.0'],
                       ['2 3'], ['１'], [' 2\n'], ['4']):
            response = self.response([('Content-Length', n) for n in values],length=2)
            with self.subTest(lengths=values), self.assertRaises(http.client.HTTPException):
                p.ResponseGuard().https_response(None,response)
            response.close.assert_called_once_with()
            response.read.assert_not_called()

    def test_conflicting_or_unparsed_framing(self):
        invalid = self.response()
        invalid.headers.defects.append(ValueError('unparsed field'))
        for response in (invalid,
                self.response([('Content-Length','2'), ('Transfer-Encoding','chunked')],chunked=True),
                self.response([('Content-Length','2'), ('CONTENT-LENGTH','2')],length=2),
                self.response([('Transfer-Encoding','chunked'),('Transfer-Encoding','chunked')]),
                self.response([('Transfer-Encoding','chunked')]),
                self.response([('Transfer-Encoding','unknown')])):
            with self.assertRaises(http.client.HTTPException):
                p.ResponseGuard().https_response(None,response)
            response.close.assert_called_once_with()
            response.read.assert_not_called()

    def opener(self, *handlers):
        with patch.object(p,'https_context',return_value=ssl.create_default_context()) as tls, \
                patch.object(urllib.request,'getproxies',return_value={}):
            opener = p.https_opener(ROOT, *handlers)
            tls.assert_called_once_with(ROOT)
        self.assertIsInstance(opener.process_response['https'][0],p.ResponseGuard)
        return opener

    def test_checks_each_hop_before_redirect_or_error_handler(self):
        for code in (200,302,404):
            bad = self.response([('Location','https://example.invalid/end'),
                                 ('Content-Length','2'),('Content-Length','3')],status=code)
            with patch.object(urllib.request.HTTPSHandler,'https_open',return_value=bad) as fetch:
                with self.subTest(code=code), self.assertRaises(http.client.HTTPException):
                    self.opener().open('https://example.invalid/first',timeout=5)
                self.assertEqual(fetch.call_count,1)
                bad.read.assert_not_called()
                bad.close.assert_called_once_with()

    def test_valid_redirect_cannot_bypass_next_check(self):
        first = self.response([('Location','https://example.invalid/end')],status=302)
        second = self.response([('Content-Length','invalid')])
        with patch.object(urllib.request.HTTPSHandler,'https_open',side_effect=[first,second]) as fetch:
            with self.assertRaises(http.client.HTTPException):
                self.opener().open('https://example.invalid/first',timeout=5)
            self.assertEqual(fetch.call_count,2)
            second.close.assert_called_once_with()
            second.read.assert_not_called()

    def test_pinned_download_and_article_redirect_restrictions_preserved(self):
        for handler in (load('python-verifier-wheels').NoRedirect(),
                        load('security-prepare-inventory').NoRedirect(),
                        load('security-vendor-notices').NoArticleRedirect()):
            first = self.response([('Location','https://example.invalid/end')],status=302)
            with patch.object(urllib.request.HTTPSHandler,'https_open',return_value=first) as fetch:
                with self.assertRaises(ValueError):
                    self.opener(handler).open('https://example.invalid/first',timeout=5)
                self.assertEqual(fetch.call_count,1)

    def test_reject_downgrade_before_open(self):
        with patch.object(urllib.request.HTTPHandler,'http_open') as fetch:
            with self.assertRaises(http.client.HTTPException):
                self.opener().open('http://example.invalid/',timeout=5)
            fetch.assert_not_called()

    def test_preempting_response_processor_fails_closed(self):
        class EarlyProcessor(urllib.request.BaseHandler):
            handler_order = 1
            def https_response(self,request,response):
                return response
        with self.assertRaises(http.client.HTTPException):
            self.opener(EarlyProcessor())

    def test_reviewed_http_callers_use_project_opener(self):
        # Walk only the active consumers. Their reviewed contents and the full
        # Python entry set are independently pinned by the release policy.
        entries = {'node-toolchain':1, 'python-verifier-wheels':1, 'security-audit':1,
            'security-native-advisories':1, 'security-openssl-supplier':1,
            'security-prepare-inventory':1, 'security-project-applicability':1,
            'security-runtime-advisories':1, 'security-supplier-notices':1,
            'security-toolchain-advisories':1, 'security-vendor-notices':2}
        for name,count in entries.items():
            text=(ROOT/'scripts'/(name+'.py')).read_text()
            calls=[node for node in ast.walk(ast.parse(text)) if isinstance(node,ast.Call)]
            guarded=[n for n in calls if isinstance(n.func,ast.Attribute) and n.func.attr=='open'
                     and any(k.arg=='timeout' for k in n.keywords)]
            with self.subTest(name=name):
                self.assertEqual(len(guarded),count)
                self.assertNotIn('urllib.request.urlopen(',text)
                self.assertNotIn('urllib.request.build_opener(',text)
                self.assertIn('https_opener(',text)


class PythonToolchainTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.policy=p.configuration()
        path=self.root/p.CONFIG;path.parent.mkdir(parents=True);path.write_text(json.dumps(self.policy))

    def info(self,role='project-runtime'):
        prefix=self.root/p.ROLES[role]
        ca=str(prefix/'lib/certifi/cacert.pem')
        return {'python':'3.12.14','prefix':str(prefix),'basePrefix':'/fixture/shared',
                'purelib':str(prefix/'lib'),'packages':[
                    {'name':'pip','origin':'pip','version':'26.2.2'},
                    {'name':'certifi','origin':'certifi','version':self.policy['packages']['certifi']['version'],'caPath':ca,'caSHA256':self.policy['packages']['certifi']['caSHA256']},
                    {'name':'certifi','origin':'pip/_vendor/certifi','version':self.policy['packages']['pip']['vendoredCertifi'],'caPath':ca,'caSHA256':self.policy['packages']['pip']['caSHA256']}]}

    def test_owned_venv_and_both_ca_copies_required(self):
        info=self.info();self.assertTrue(p.validate_current(info,self.policy,self.root))
        for index in (1,2):
            changed=copy.deepcopy(info);changed['packages'][index]['caSHA256']='0'*64
            with self.assertRaises(ValueError):p.validate_current(changed,self.policy,self.root)
        for origin in ['pip','certifi','pip/_vendor/certifi']:
            changed=copy.deepcopy(info);changed['packages']=[r for r in changed['packages'] if r['origin']!=origin]
            with self.assertRaises(ValueError):p.validate_current(changed,self.policy,self.root)

    def test_distinct_pinned_ca_versions_are_valid_but_swapping_is_rejected(self):
        info=self.info()
        self.assertNotEqual(info['packages'][1]['version'],info['packages'][2]['version'])
        p.validate_current(info,self.policy,self.root)
        changed=copy.deepcopy(info)
        changed['packages'][1]['caSHA256'],changed['packages'][2]['caSHA256']=changed['packages'][2]['caSHA256'],changed['packages'][1]['caSHA256']
        with self.assertRaises(ValueError):p.validate_current(changed,self.policy,self.root)
        for index in (1,2):
            changed=copy.deepcopy(info);changed['packages'][index]['version']='2026.10.20'
            with self.assertRaises(ValueError):p.validate_current(changed,self.policy,self.root)

    def test_each_origin_requires_its_own_fingerprint(self):
        for name in ('pip','certifi'):
            changed=copy.deepcopy(self.policy);changed['packages'][name].pop('caSHA256')
            (self.root/p.CONFIG).write_text(json.dumps(changed))
            with self.assertRaises(ValueError):p.configuration(self.root)
        changed=copy.deepcopy(self.policy);changed['schemaVersion']=1
        (self.root/p.CONFIG).write_text(json.dumps(changed))
        with self.assertRaises(ValueError):p.configuration(self.root)

    def test_pip_wheel_checks_vendored_version_without_importing_it(self):
        wheel=self.root/'pip-fixture.whl';ca=b'fixture vendor CA'
        with zipfile.ZipFile(wheel,'w') as z:
            z.writestr('pip-26.2.2.dist-info/METADATA','Name: pip\nVersion: 26.2.2\n')
            z.writestr('pip/_vendor/certifi/cacert.pem',ca)
            z.writestr('pip/_vendor/certifi/__init__.py','__version__ = "2026.10.19"\nraise RuntimeError("must not execute")')
        row={'version':'26.2.2','sha256':p.sha(wheel),'caSHA256':hashlib.sha256(ca).hexdigest(),'vendoredCertifi':'2026.10.19'}
        p.verify_wheel(wheel,'pip',row,{})
        with self.assertRaises(ValueError):p.verify_wheel(wheel,'pip',{**row,'vendoredCertifi':'2026.10.23'},{})
        with self.assertRaises(ValueError):p.verify_wheel(wheel,'pip',{**row,'caSHA256':'0'*64},{})

    def test_shared_interpreter_external_sites_and_role_mismatch_rejected(self):
        for change in [{'basePrefix':self.info()['prefix']},{'purelib':'/fixture/shared/lib'}, {'prefix':'/fixture/shared'}]:
            with self.subTest(change=change),self.assertRaises(ValueError):
                p.validate_current({**self.info(),**change},self.policy,self.root)
        with self.assertRaises(ValueError):p.validate_current(self.info(),self.policy,self.root,'security-tools')

    def test_path_escape_and_symlink_preserved(self):
        (self.root/'.build').mkdir();target=self.root/'.build/escape';target.symlink_to('/tmp')
        with self.assertRaises(ValueError):p.owned_path(target,self.root)
        with self.assertRaises(ValueError):p.owned_path(self.root/'.build/../outside',self.root)

    def test_bad_hash_metadata_or_ca_never_becomes_installable(self):
        wheel=self.root/'fixture.whl';ca=b'ordinary metadata fixture'
        with zipfile.ZipFile(wheel,'w') as z:
            z.writestr('certifi-2026.10.19.dist-info/METADATA','Name: certifi\nVersion: 2026.10.19\n')
            z.writestr('certifi/cacert.pem',ca)
        row={'version':'2026.10.19','sha256':p.sha(wheel),'caSHA256':hashlib.sha256(ca).hexdigest()};policy={}
        p.verify_wheel(wheel,'certifi',row,policy)
        with self.assertRaises(ValueError):p.verify_wheel(wheel,'certifi',{**row,'sha256':'0'*64},policy)
        with self.assertRaises(ValueError):p.verify_wheel(wheel,'certifi',{**row,'caSHA256':'0'*64},policy)

    def test_download_failure_precedes_any_environment_change(self):
        with patch.object(p,'prepare',side_effect=ValueError('hash mismatch')),patch.object(p.subprocess,'run') as run:
            with self.assertRaises(ValueError):p.setup(self.root,rebuild=True)
        run.assert_not_called();self.assertFalse((self.root/'.build/python-runtime').exists())

    def test_clean_environment_does_not_inherit_index_or_ca_overrides(self):
        with patch.dict('os.environ',{'PIP_INDEX_URL':'private fixture','SSL_CERT_FILE':'wrong','PYTHONPATH':'wrong','PATH':'/usr/bin'},clear=True):
            env=p.clean_environment()
        self.assertNotIn('PIP_INDEX_URL',env);self.assertNotIn('SSL_CERT_FILE',env);self.assertNotIn('PYTHONPATH',env)
        self.assertEqual(env['PATH'],'/usr/bin')

    def test_security_floor_and_artifact_identity(self):
        for name,value in [('url','http://example.invalid/pip.whl'),('sha256','bad'),('version','25.0.1')]:
            changed=copy.deepcopy(self.policy);changed['packages']['pip'][name]=value
            (self.root/p.CONFIG).write_text(json.dumps(changed))
            with self.assertRaises(ValueError):p.configuration(self.root)

    def test_installs_only_offline_wheels_and_failure_stops_before_next_role(self):
        import subprocess
        for relative in p.ROLES.values():
            target=self.root/relative;(target/'bin').mkdir(parents=True)
            (target/'pyvenv.cfg').write_text('fixture');(target/'bin/python3').write_text('fixture')
        wheels=[self.root/'pip.whl',self.root/'certifi.whl']
        sequence=[]
        for role in p.ROLES:sequence.extend([self.info(role),self.info(role)])
        with patch.object(p,'prepare',return_value=wheels),patch.object(p,'inspect_environment',side_effect=sequence),patch.object(p.subprocess,'run') as run:
            p.setup(self.root)
        self.assertEqual(run.call_count,2)
        for call in run.call_args_list:
            args=call.args[0];self.assertIn('--no-index',args);self.assertIn('--no-deps',args)
            self.assertIn('--isolated',args);self.assertEqual(args[-2:],list(map(str,wheels)))
        with patch.object(p,'prepare',return_value=wheels),patch.object(p,'inspect_environment',return_value=self.info()) as inspect,patch.object(p.subprocess,'run',side_effect=subprocess.CalledProcessError(1,'fixture')),patch.object(p,'validate_current') as validate:
            with self.assertRaises(subprocess.CalledProcessError):p.setup(self.root)
        self.assertEqual(inspect.call_count,1);validate.assert_not_called()

    def test_https_context_uses_explicit_reviewed_bundle(self):
        with patch.object(p,'ca_path',return_value='/fixture/reviewed.pem'),patch.object(p.ssl,'create_default_context') as create:
            p.https_context(self.root)
        create.assert_called_once_with(cafile='/fixture/reviewed.pem')

class PythonInventoryAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        (self.root/'Tests/Security').mkdir(parents=True);(self.root/'Tests/Security/requirements.txt').write_text('cryptography==50.0.2\n')
        self.policy=p.configuration();self.environments=[]
        for role in p.ROLES:
            self.environments.append({'role':role,'packages':[
                {'name':'pip','version':'25.0.1','origin':'pip'},
                {'name':'certifi','version':self.policy['packages']['certifi']['version'],'origin':'certifi','caSHA256':self.policy['packages']['certifi']['caSHA256']},
                {'name':'certifi','version':'2024.08.30','origin':'pip/_vendor/certifi','caSHA256':'old fixture'}]})

    def scan(self,fetch):
        report={'errors':[],'findings':[]}
        with patch.object(a,'ROOT',self.root),patch.object(a.python_tools,'configuration',return_value=self.policy),patch.object(a.python_tools,'inventory',return_value=self.environments),patch.object(a,'get_json',side_effect=fetch):
            a.scan_verifier(report)
        return report

    def test_vendored_copy_detected_even_when_standalone_is_fixed_and_aliases_merge(self):
        calls=[]
        def fetch(url,payload):
            calls.append(payload)
            if payload['package']['name']=='certifi' and payload['version']=='2024.8.30':
                return {'vulns':[{'id':'PYSEC-fixture','aliases':['GHSA-fixture'],'database_specific':{'severity':'CRITICAL'},
                    'affected':[{'package':{'name':'certifi'},'ranges':[{'events':[{'introduced':'0'},{'fixed':'2026.10.19'}]}]}]},
                    {'id':'GHSA-fixture','database_specific':{'severity':'CRITICAL'}}]}
            return {'vulns':[]}
        report=self.scan(fetch);self.assertEqual(len(report['findings']),1)
        f=report['findings'][0];self.assertEqual(f['id'],'GHSA-fixture');self.assertEqual(f['severity'],'critical')
        self.assertEqual(len(f['dependencyPaths']),2);self.assertEqual(f['fixedVersion'],'2026.10.19');self.assertTrue(a.blocking(report))
        self.assertTrue(any(x['version']=='26.2.2' for x in calls))
        self.assertNotIn(str(self.root),json.dumps(report))

    def test_current_vendor_ca_tamper_is_rejected_independently(self):
        for env in self.environments:
            env['packages'][2].update(version=self.policy['packages']['pip']['vendoredCertifi'],caSHA256=self.policy['packages']['pip']['caSHA256'])
        report=self.scan(lambda *args:{'vulns':[]})
        bundles=report['pythonTooling']['caBundles']
        self.assertNotEqual(bundles['certifi']['caSHA256'],bundles['pip/_vendor/certifi']['caSHA256'])
        self.environments[0]['packages'][2]['caSHA256']=self.policy['packages']['certifi']['caSHA256']
        with self.assertRaises(ValueError):self.scan(lambda *args:{'vulns':[]})

    def test_missing_env_current_ca_tamper_and_query_failure_do_not_pass(self):
        self.environments[0]['packages'][1]['caSHA256']='changed'
        with self.assertRaises(ValueError):self.scan(lambda *args:{'vulns':[]})
        self.environments[0]['packages'][1]['caSHA256']=self.policy['packages']['certifi']['caSHA256']
        with self.assertRaises(OSError):self.scan(lambda *args:(_ for _ in ()).throw(OSError('offline')))
        self.environments[0]['packages'].pop()
        with self.assertRaises(ValueError):self.scan(lambda *args:{'vulns':[]})

if __name__=='__main__':unittest.main()
