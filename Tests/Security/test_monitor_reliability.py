"""Synthetic monitor status and publication fixtures; no network or exploits."""
import copy
import datetime as dt
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
import zipfile
import os
import runpy
import subprocess
from unittest.mock import patch
from test_security_issues import FakeGitHub

ROOT=Path(__file__).resolve().parents[2]
def load(name):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/f'{name}.py')
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
h=load('security-monitor-health');r=load('security-monitor-receipt');n=load('sync-security-health')
ENV={'GITHUB_ACTIONS':'true','GITHUB_REPOSITORY':'crazy01100/myterm','GITHUB_REF':'refs/heads/main',
     'GITHUB_EVENT_NAME':'schedule','GITHUB_SHA':'a'*40,'GITHUB_RUN_ID':'1','GITHUB_RUN_ATTEMPT':'2',
     'SCAN_OUTCOME':'success','RISK_ISSUES_OUTCOME':'success','NOTICE_ISSUES_OUTCOME':'success'}

class MonitorHealthTests(unittest.TestCase):
    def test_failed_restore_cannot_start_a_fresh_scan_or_publish(self):
        workflow = (ROOT/'.github/workflows/security-checks.yml').read_text()
        restore, rest = workflow.split('      - name: Scan source and released App\n')
        self.assertIn('        id: restore\n', restore)
        self.assertIn("        if: success() && steps.restore.outcome == 'success'", rest.split('run:')[0])
        for step in ('notice_issues', 'risk_issues'):
            condition = rest.split('        id: '+step+'\n')[1].splitlines()[0]
            self.assertIn("&& steps.scan.outcome != 'skipped'", condition)
        self.assertIn('      - name: Save monitor evidence\n        if: always()', rest)

    def setUp(self):
        self.now=dt.datetime.now(dt.timezone.utc)
        self.workflow={'path':'.github/workflows/security-checks.yml','state':'active'}
        self.run={'id':1,'path':self.workflow['path'],'event':'schedule','head_branch':'main',
            'head_repository':{'full_name':h.REPOSITORY},'status':'completed','conclusion':'success',
            'updated_at':self.now.isoformat(),'html_url':'https://github.com/crazy01100/myterm/actions/runs/1',
            'run_attempt':2,'head_sha':'a'*40}
        self.artifact={'id':2,'name':'security-monitor-state','expired':False,'workflow_run':{'id':1},'created_at':self.now.isoformat()}
    def test_latest_attempt_artifact_uses_creation_time_not_id_or_list_order(self):
        old={**self.artifact,'id':99,'created_at':(self.now-dt.timedelta(minutes=5)).isoformat()}
        for artifacts in ([old,self.artifact],[self.artifact,old]):
            self.assertEqual(h.evaluate(self.workflow,[self.run],artifacts,now=self.now)['artifactId'],2)
    def test_missing_future_or_ambiguous_artifact_time_fails_closed(self):
        for rows in ([{**self.artifact,'created_at':None}],
                     [{**self.artifact,'created_at':(self.now+dt.timedelta(minutes=1)).isoformat()}],
                     [self.artifact,{**self.artifact,'id':3}]):
            with self.subTest(rows=rows),self.assertRaises(ValueError):h.latest_artifact(rows,now=self.now)
    def test_restore_selects_newest_created_report_even_with_lower_id(self):
        old={**self.artifact,'id':99,'created_at':(self.now-dt.timedelta(minutes=5)).isoformat()}
        blob=io.BytesIO()
        with zipfile.ZipFile(blob,'w') as archive:archive.writestr('security-report.json',json.dumps({'source':'latest-attempt'}))
        run={**self.run,'head_repository':{'id':11}}
        responses={'repos/owner/repo/actions/artifacts?name=security-monitor-state&per_page=10':json.dumps({'artifacts':[old,self.artifact]}).encode(),
                   'repos/owner/repo':json.dumps({'default_branch':'main','id':11}).encode(),
                   'repos/owner/repo/actions/runs/1':json.dumps(run).encode(),
                   'repos/owner/repo/actions/artifacts/2/zip':blob.getvalue()}
        with tempfile.TemporaryDirectory() as directory:
            target=Path(directory)/'previous.json'
            with patch.dict(os.environ,{'GITHUB_REPOSITORY':'owner/repo','GITHUB_RUN_ID':'10'}), \
                 patch('sys.argv',['restore',str(target)]), \
                 patch('subprocess.check_output',side_effect=lambda args,**kw:responses[args[-1]]):
                runpy.run_path(str(ROOT/'scripts/restore-security-monitor.py'),run_name='__main__')
            self.assertEqual(json.loads(target.read_text()),{'source':'latest-attempt'})
    def test_new_failure_is_not_hidden_by_previous_success(self):
        failed={**self.run,'id':3,'conclusion':'failure'}
        self.run['updated_at']=(self.now-dt.timedelta(hours=12)).isoformat()
        self.assertEqual(h.evaluate(self.workflow,[self.run,failed],[self.artifact],now=self.now)['status'],'latest-run-failed')
    def test_24_hour_delay_and_48_hour_stale_thresholds(self):
        for hours,status in [(12,'healthy'),(24,'healthy'),(25,'delayed'),(48,'delayed'),(49,'stale')]:
            self.run['updated_at']=(self.now-dt.timedelta(hours=hours)).isoformat()
            self.assertEqual(h.evaluate(self.workflow,[self.run],[self.artifact],now=self.now)['status'],status)
    def test_receipt_binds_report_and_exact_run_attempt(self):
        report={'scanStatus':'complete','errors':[],'releaseTag':'v1','checkedAt':self.now.isoformat(),
            'findings':[{'severity':'high'}], 'toolchainCoverage':{'schemaVersion':1,'checksComplete':True,
            'errors':[],'inventoryDigest':'b'*64,'coverage':[{'checksComplete':True}],
            'supplierLimitations':[],'status':'complete'}}
        from rdp_fixture import with_rdp, native
        with_rdp(report)
        raw=json.dumps(report).encode()
        receipt={'schemaVersion':1,'complete':True,'reportSHA256':hashlib.sha256(raw).hexdigest(),
                 'riskIssues':'success','noticeIssues':'success','runId':1,'runAttempt':2,'headSHA':'a'*40}
        receipt['rdpDigest']=native.validate(report)
        def archive():
            out=io.BytesIO()
            with zipfile.ZipFile(out,'w') as z:
                z.writestr('security-report.json',raw);z.writestr('security-monitor-receipt.json',json.dumps(receipt))
            return out.getvalue()
        expected={'runId':1,'runAttempt':2,'headSHA':'a'*40}
        self.assertIn('scanCheckedAt',h.retained_report(archive(),expected_run=expected)) # Findings are not failure.
        for field,value in [('rdpDigest','d'*64),('reportSHA256','c'*64),('runAttempt',1),('headSHA','d'*40),('noticeIssues','failure')]:
            original=receipt[field];receipt[field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):h.retained_report(archive(),expected_run=expected)
            receipt[field]=original

class HistoricalNativeTests(unittest.TestCase):
    """Synthetic main with a different set of reviewed native inputs on each commit."""

    def setUp(self):
        from rdp_fixture import copy_sources, native, with_rdp
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        copy_sources(self.root)
        (self.root/'scripts').mkdir()
        self.git('init', '-q', '-b', 'main')
        # The data snapshot must never import a verifier from the previous commit.
        (self.root/'scripts/security-rdp.py').write_text('raise AssertionError("old code")\n')
        recipe = self.root/'Native/RDP/recipe/ssl.sh'
        recipe.write_bytes(recipe.read_bytes() + b'\n# historical recipe\n')
        lock = self.root/native.POLICY
        config = json.loads(lock.read_bytes())
        config['files']['recipe/ssl.sh'] = hashlib.sha256(recipe.read_bytes()).hexdigest()
        lock.write_text(json.dumps(config))
        self.git('add', '.')
        self.git('commit', '-qm', 'previous')
        self.old = self.git('rev-parse', 'HEAD')
        self.git('commit', '-q', '--allow-empty', '-m', 'current')
        self.expected = dict(runId=42, runAttempt=1, headSHA=self.old)
        self.report = dict(checkedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
                           sourceReview=dict(checkoutCommit=self.old),
                           scanStatus='complete', errors=[], releaseTag='v1', findings=[],
                           toolchainCoverage=dict(schemaVersion=1, checksComplete=True, errors=[],
                               coverage=[dict(checksComplete=True)], inventoryDigest='b'*64,
                               status='complete', supplierLimitations=[]))
        with_rdp(self.report)
        self.report['rdpCoverage']['current-source']['sourceDigest'] = native.source(self.root)[1]
        self.receipt = dict(self.expected, schemaVersion=1, complete=True, riskIssues='success',
                            noticeIssues='success', rdpDigest=native.validate(self.report, self.root))
        self.enterContext(patch.object(h, '__file__', str(self.root/'scripts/security-monitor-health.py')))
        self.enterContext(patch.object(h, 'rdp_module', return_value=native))

    def git(self, *args):
        return subprocess.check_output(['git', '-c', 'user.name=Fixture', '-c',
                    'user.email=test@example.invalid', *args], cwd=self.root,
                    env={'PATH':os.environ['PATH'], 'HOME':str(self.root),
                         'GIT_CONFIG_NOSYSTEM':'1'}, text=True).strip()

    def archive(self):
        raw = json.dumps(self.report).encode()
        blob = io.BytesIO()
        with zipfile.ZipFile(blob, 'w') as archive:
            archive.writestr('security-report.json', raw)
            archive.writestr('security-monitor-receipt.json', json.dumps(
                dict(self.receipt, reportSHA256=hashlib.sha256(raw).hexdigest())))
        return blob.getvalue()

    def test_historical_inputs_only_for_restore(self):
        data = self.archive()
        self.assertIn('scanCheckedAt', h.retained_report(data, expected_run=self.expected, restore=True))
        for kwargs in ({}, dict(expected_run=self.expected, require_rdp=True), dict(restore=True),
                       dict(restore=True, expected_run=self.expected, require_rdp=True)):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                h.retained_report(data, **kwargs)

    def historical_patches(self, change):
        """Rebind the synthetic ancestor and its receipt to the modified inventory."""
        from rdp_fixture import native
        root = self.root/'Native/RDP'
        index = root/'patches.json'
        patches = json.loads(index.read_bytes())
        change(patches, root)
        index.write_text(json.dumps(patches))
        lock = self.root/native.POLICY
        config = json.loads(lock.read_bytes())
        files = config['files']
        for name in list(files):
            if name.startswith('patches/') and not (root/name).exists():
                del files[name]
        files['patches.json'] = hashlib.sha256(index.read_bytes()).hexdigest()
        lock.write_text(json.dumps(config))
        self.git('add', '.')
        self.git('commit', '-qm', 'historical inventory')
        commit = self.git('rev-parse', 'HEAD')
        self.git('commit', '-q', '--allow-empty', '-m', 'descendant')
        self.expected['headSHA'] = self.receipt['headSHA'] = commit
        self.report['sourceReview']['checkoutCommit'] = commit
        coverage = self.report['rdpCoverage']
        coverage['current-source'].update(sourceDigest=native.digest(files), patches=len(patches))
        self.receipt['rdpDigest'] = native.digest(coverage)

    def test_previous_patch_count_only_from_verified_snapshot(self):
        from rdp_fixture import native
        def fewer(patches, root):
            (root/patches.popitem()[1]['file']).unlink()
        self.historical_patches(fewer)
        data = self.archive()
        self.assertIn('scanCheckedAt', h.retained_report(data, expected_run=self.expected, restore=True))
        with self.assertRaisesRegex(ValueError, 'patch inventory'):
            native.validate(self.report, self.root)
        coverage = self.report['rdpCoverage']
        row = coverage['current-source']
        for wrong in (native.CURRENT_PATCH_COUNT, float(row['patches']), 0, None):
            with self.subTest(count=wrong), patch.dict(row, patches=wrong):
                # Even an internally consistent report and receipt cannot set the count.
                with patch.dict(self.receipt, rdpDigest=native.digest(coverage)):
                    with self.assertRaisesRegex(ValueError, 'incomplete coverage'):
                        h.retained_report(self.archive(), expected_run=self.expected, restore=True)

    def test_duplicate_patch_reference_rejected_in_restore(self):
        def duplicate(patches, root):
            patches['client/SDL/SDL3/duplicate.cpp'] = next(iter(patches.values()))
        self.historical_patches(duplicate)
        with self.assertRaisesRegex(ValueError, 'patch inventory'):
            h.retained_report(self.archive(), expected_run=self.expected, restore=True)

    def test_duplicate_patch_key_is_not_silently_collapsed(self):
        from rdp_fixture import native
        index = self.root/'Native/RDP/patches.json'
        key, row = next(iter(json.loads(index.read_bytes()).items()))
        index.write_text('{' + json.dumps(key) + ':' + json.dumps(row) + ',' + index.read_text().lstrip()[1:])
        lock = self.root/native.POLICY
        config = json.loads(lock.read_bytes())
        config['files']['patches.json'] = hashlib.sha256(index.read_bytes()).hexdigest()
        lock.write_text(json.dumps(config))
        with self.assertRaisesRegex(ValueError, 'duplicate inventory field'):
            native.source(self.root)

    def test_missing_patch_rejected_in_restore(self):
        def missing(patches, root):
            (root/next(iter(patches.values()))['file']).unlink()
        self.historical_patches(missing)
        with self.assertRaisesRegex(ValueError, 'patch inventory'):
            h.retained_report(self.archive(), expected_run=self.expected, restore=True)

    def test_empty_patch_inventory_rejected_in_restore(self):
        def empty(patches, root):
            for item in patches.values():
                (root/item['file']).unlink()
            patches.clear()
        self.historical_patches(empty)
        with self.assertRaisesRegex(ValueError, 'patch inventory'):
            h.retained_report(self.archive(), expected_run=self.expected, restore=True)

    def test_patch_hash_mismatch_rejected_in_restore(self):
        def mismatch(patches, root):
            next(iter(patches.values()))['patchSHA256'] = '0'*64
        self.historical_patches(mismatch)
        with self.assertRaisesRegex(ValueError, 'unreviewed patch'):
            h.retained_report(self.archive(), expected_run=self.expected, restore=True)

    def test_commit_and_receipt_identity_must_match(self):
        for key, value in [('runAttempt', 2), ('runId', 44), ('headSHA', self.git('rev-parse','HEAD'))]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                h.retained_report(self.archive(), expected_run={**self.expected,key:value}, restore=True)
        self.report['sourceReview']['checkoutCommit'] = 'f'*40
        with self.assertRaisesRegex(ValueError, 'commit mismatch'):
            h.retained_report(self.archive(), expected_run=self.expected, restore=True)

    def test_native_proof_and_receipt_still_required(self):
        with patch.dict(self.receipt, rdpDigest='b'*64):
            with self.assertRaisesRegex(ValueError, 'evidence mismatch'):
                h.retained_report(self.archive(), expected_run=self.expected, restore=True)
        self.report['rdpCoverage']['current-source']['patches'] = 25
        with self.assertRaisesRegex(ValueError, 'incomplete coverage'):
            h.retained_report(self.archive(), expected_run=self.expected, restore=True)

    def test_non_ancestor_and_redirected_inputs_rejected(self):
        self.git('switch', '-qc', 'other')
        (self.root/'Native/RDP/link').symlink_to('manifest.json')
        self.git('add','Native/RDP/link')
        self.git('commit','-qm','redirected')
        other = self.git('rev-parse','HEAD')
        self.report['sourceReview']['checkoutCommit'] = other
        with self.assertRaisesRegex(ValueError, 'Unexpected historical input'):
            h.historical_rdp_digest(self.report, other)
        self.git('switch','-q','main')
        with self.assertRaises(subprocess.CalledProcessError):
            h.historical_rdp_digest(self.report, other)


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'security-report.json';self.path.write_text(json.dumps({'scanStatus':'complete','errors':[]}))
        self.proof={'applied':True,'reportSHA256':hashlib.sha256(self.path.read_bytes()).hexdigest()}
        for name in ('security-issues-result.json','security-monitor-status-result.json'):
            self.path.with_name(name).write_text(json.dumps(self.proof))
    def test_both_publishers_and_trusted_run_are_required(self):
        self.assertTrue(r.build(self.path,ENV)['complete'])
        for change in ({'NOTICE_ISSUES_OUTCOME':'failure'},{'SCAN_OUTCOME':'failure'},
                       {'GITHUB_REPOSITORY':'someone/fork'},{'GITHUB_EVENT_NAME':'pull_request'}):
            self.assertFalse(r.build(self.path,{**ENV,**change})['complete'])
    def test_missing_dry_run_or_previous_report_publication_cannot_pass(self):
        p=self.path.with_name('security-issues-result.json')
        for proof in ({**self.proof,'applied':False},{**self.proof,'reportSHA256':'0'*64}):
            p.write_text(json.dumps(proof));self.assertFalse(r.build(self.path,ENV)['complete'])
        p.unlink();self.assertFalse(r.build(self.path,ENV)['complete'])

    def tracked_publication(self):
        triage=load('security-risk-triage')
        report={'scanStatus':'complete','errors':[],'trackingVersion':1,'gateEvaluation':{'purpose':'monitor'},
                'releaseTag':'v1','sourceReview':{'sourceVerified':True,'checkoutCommit':'a'*40,'grantsRiskException':False},
                'toolchainCoverage':{'schemaVersion':1,'checksComplete':True,'status':'complete','coverage':[{'checksComplete':True}],
                                     'inventoryDigest':'b'*64,'supplierLimitations':[],'errors':[]},
                'findings':[],'checkedAt':dt.datetime.now(dt.timezone.utc).isoformat(),
                'riskTriage':{'rows':[],'schemaVersion':1,'grantsRiskException':False,'findingDigest':triage.digest([])}}
        self.path.write_text(json.dumps(report))
        data={'runId':1,'runAttempt':2,'reportSHA256':hashlib.sha256(self.path.read_bytes()).hexdigest(),
              'applied':True,'candidateDigest':triage.digest([])}
        binding={'number':501,'environment':'ci','origins':['project-npm'],'protected':False,'snapshot':'d'*64}
        risk={**data,'issueBindings':{'e'*64:binding}}
        self.risk=self.path.with_name('security-issues-result.json')
        self.notices=self.path.with_name('security-monitor-status-result.json')
        self.risk.write_text(json.dumps(risk));self.notices.write_text(json.dumps(data))
        self.expected={'runId':1,'runAttempt':2,'headSHA':'a'*40}
        receipt=r.build(self.path,ENV)
        self.assertTrue(receipt['complete'])
        self.path.with_name('security-monitor-receipt.json').write_text(json.dumps(receipt))
        return risk

    def archive(self):
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,'w') as archive:
            for f in self.path.parent.glob('security-*.json'):
                archive.writestr(f.name,f.read_bytes())
        return buf.getvalue()

    def test_native_environment_is_not_a_component_role(self):
        from rdp_fixture import with_rdp
        from test_monitor_merge_scope import a as audit

        inventory=load('security-toolchain-inventory')
        for actions,expected in (('true','ci'),('false','local')):
            with patch.dict(os.environ,{'GITHUB_ACTIONS':actions}):
                self.assertEqual(inventory.execution_environment(),expected)
        for env in ('ci','local','deployment'):
            report=dict(observedEnvironment=env,checkedAt='fixture',findings=[])
            def scan(request):
                self.assertEqual(request['environment'],env)
                self.assertEqual(request['coverage'][0]['evidence'][0]['role'],'native-rdp')
                return dict(findings=[],queriedAdvisories=1)
            with_rdp(report,scan_openssl=scan)
        for env in ('native-rdp',None,'unknown'):
            with self.assertRaisesRegex(ValueError,'execution environment'):
                with_rdp(dict(observedEnvironment=env,checkedAt='fixture'),scan_openssl=self.fail)
        with patch.object(inventory,'inventory',return_value=dict(environment='ci')), \
                patch.object(audit,'load',return_value=inventory), \
                self.assertRaisesRegex(ValueError,'environment changed'):
            audit.scan_toolchain(dict(observedEnvironment='local'))

    def test_native_openssl_from_collection_to_same_attempt_health(self):
        from rdp_fixture import with_rdp
        from test_monitor_integration import ReadbackGitHub, m as notices
        from test_monitor_merge_scope import a as audit, report_for
        from test_security_issues import s as issues

        provider=load('security-native-advisories')
        def fetch(url):
            if not url.endswith('.json'):
                return '<a href="#CVE-2099-1234">fixture</a>'
            product=dict(vendor='OpenSSL',product='OpenSSL',defaultStatus='unaffected',
                         versions=[dict(version='3.0.0',lessThan='4.0.0',status='affected')])
            return dict(cveMetadata=dict(cveId='CVE-2099-1234',state='PUBLISHED'),
                        containers=dict(cna=dict(title='Fixture',affected=[product])))

        tool=provider.scan_openssl(dict(environment='ci',coverage=[dict(id='python',evidence=[
            dict(component='openssl',role='python-runtime',vendorVersion='3.5.9')])]),fetch)['findings'][0]
        tool['queryComplete']=True
        report=report_for(expanded=[tool])
        report.update(schemaVersion=1,trackingVersion=1,gateEvaluation=dict(purpose='monitor'),
                      checkedAt=dt.datetime.now(dt.timezone.utc).isoformat(),releaseTag='v1.0.0',
                      sourceReview=dict(sourceVerified=True,grantsRiskException=False,
                                        policySHA256='b'*64,checkoutCommit=ENV['GITHUB_SHA']),
                      observedEnvironment='ci',observedOrigins=tool['dependencyPaths'])
        report['toolchainCoverage'].update(schemaVersion=1,status='complete',coverage=[dict(checksComplete=True)],
                                           inventoryDigest='c'*64,supplierLimitations=[],errors=[])
        with_rdp(report,scan_openssl=lambda inventory:provider.scan_openssl(inventory,fetch))
        app=report['findings'][-1]
        app['queryComplete']=True
        self.assertEqual(app['environmentObservations'],[dict(environment='ci',origin='native-rdp/openssl',
                                                               versions=[app['version']])])
        self.assertEqual(app['nativeRecord']['origin'],'native-rdp/openssl')
        self.assertEqual(tool['environmentObservations'][0]['origin'],'python-runtime/openssl')
        for change in (dict(environment='local'),dict(origin='python-runtime/openssl'),dict(versions=['0.0.0'])):
            def changed(inventory):
                result=provider.scan_openssl(inventory,fetch)
                result['findings'][0]['environmentObservations'][0].update(change)
                return result
            with self.subTest(change=change),self.assertRaisesRegex(ValueError,'OpenSSL observation'):
                with_rdp(dict(checkedAt=report['checkedAt'],observedEnvironment='ci'),scan_openssl=changed)
        collectors=report['collectionEvidence']['collectors']
        next(c for c in collectors if c['collector']=='app-source')['findings']=[audit.risk_projection(app)]
        audit.record_collection(report,'released-app',len(report['findings']),True)
        # Keep required reviewed notices present alongside the synthetic new observation.
        use=audit.project_applicability().native_applicability()
        components={c['component']:c for c in report['rdpCoverage']['current-source']['components']}
        for rule in use.configuration(ROOT)['reviews']:
            components[rule['component']].setdefault('observations',{})[rule['id']]=rule['notice']
        use.record(report,ROOT)
        triage=audit.risk_triage()
        report['riskTriage']=triage.build(report,ROOT)
        invalid=copy.deepcopy(report)
        invalid['findings'][-1]['environmentObservations'][0]['environment']='native-rdp'
        with self.assertRaisesRegex(ValueError,'Invalid environment observation'):
            issues.validate_report(invalid)
        api=ReadbackGitHub()
        stored=notices.synchronize(report,api,apply=True,environ=ENV)
        bindings={}
        actions=issues.synchronize(report,api,apply=True,environ=ENV,bindings_out=bindings)
        self.assertEqual(len(api.issues),1)
        state=notices.monitor_state.read_state(api.issues[0]['body'])
        self.assertEqual(set(state['candidateKeys']),{triage.key(app),triage.key(tool)})
        self.path.write_text(json.dumps(report))
        shared=dict(runId=1,runAttempt=2,applied=True,candidateDigest=state['candidateDigest'],
                    reportSHA256=hashlib.sha256(self.path.read_bytes()).hexdigest())
        self.path.with_name('security-monitor-status-result.json').write_text(json.dumps(dict(stored,**shared)))
        risk=self.path.with_name('security-issues-result.json')
        risk.write_text(json.dumps(dict(shared,changes=actions,issueBindings=bindings)))
        receipt=r.build(self.path,ENV)
        self.assertTrue(receipt['complete'])
        self.path.with_name('security-monitor-receipt.json').write_text(json.dumps(receipt))
        expected=dict(runId=1,runAttempt=2,headSHA=ENV['GITHUB_SHA'])
        h.retained_report(self.archive(),expected_run=expected,require_rdp=True)
        with self.assertRaises(ValueError):
            h.retained_report(self.archive(),expected_run=dict(expected,runAttempt=1),require_rdp=True)
        risk.unlink()
        self.assertFalse(r.build(self.path,ENV)['complete'])

    def test_receipt_detects_cross_attempt_and_replaced_issue_binding(self):
        risk=self.tracked_publication()
        h.retained_report(self.archive(),expected_run=self.expected)
        for file in (self.risk,self.notices):
            original=file.read_bytes()
            for change in ({'runId':2},{'runAttempt':1},{'candidateDigest':'a'*64}):
                file.write_text(json.dumps({**json.loads(original),**change}))
                self.assertFalse(r.build(self.path,ENV)['complete'])
                with self.assertRaises(ValueError):h.retained_report(self.archive(),expected_run=self.expected)
            file.write_bytes(original)
        risk['issueBindings']['e'*64]['number']=777
        self.risk.write_text(json.dumps(risk))
        with self.assertRaises(ValueError):h.retained_report(self.archive(),expected_run=self.expected)
        risk['issueBindings']['0'*64]=risk['issueBindings']['e'*64]
        self.risk.write_text(json.dumps(risk))
        self.assertFalse(r.build(self.path,ENV)['complete'])

    def make_checkpoint(self):
        self.tracked_publication()
        state=load('security-monitor-state')
        report=json.loads(self.path.read_bytes())
        report['monitorStateVersion']=1
        report['riskTriage']['policySHA256']='c'*64
        self.path.write_bytes(state.encode(report))
        hsh=state.sha(self.path.read_bytes())
        status=dict(candidateDigest=json.loads(self.risk.read_bytes())['candidateDigest'],
                    triagePolicySHA256='c'*64)
        data=dict(self.expected,schemaVersion=1,reportSHA256=hsh,historySHA256='f'*64,
                  summary=state.issue_body(state.summary_marker(status),'summary'),status=status)
        self.current=self.path.with_name(state.CURRENT)
        self.current.write_bytes(state.encode(data))
        proof=state.publication_proof(self.current.read_bytes(), 71, 'sha256:'+'e'*64)
        for path in (self.notices,self.risk):
            result=dict(json.loads(path.read_bytes()),reportSHA256=hsh,checkpoint=proof)
            if path==self.notices:result.update(number=183,action='update')
            path.write_bytes(state.encode(result))
        receipt=r.build(self.path,ENV)
        self.assertTrue(receipt['complete'])
        self.path.with_name('security-monitor-receipt.json').write_bytes(state.encode(receipt))
        return data

    def test_separate_checkpoint_required_in_health_and_restore(self):
        data=self.make_checkpoint()
        blob=self.archive()
        self.assertIn('scanCheckedAt', h.retained_report(blob,expected_run=self.expected))
        self.assertIn('scanCheckedAt', h.retained_report(blob,expected_run=self.expected,restore=True))
        for field,value in [('runId',7),('runAttempt',1),('headSHA','c'*40),('summary','edited')]:
            with self.subTest(field=field):
                self.current.write_text(json.dumps({**data,field:value}))
                self.assertFalse(r.build(self.path,ENV)['complete'])
                with self.assertRaises(ValueError):
                    h.retained_report(self.archive(),expected_run=self.expected)
        self.current.unlink()
        with self.assertRaises(ValueError):
            h.retained_report(self.archive(),expected_run=self.expected,restore=True)
        self.assertFalse(r.build(self.path,ENV)['complete'])

    def test_checkpoint_proof_must_match_both_publications(self):
        self.make_checkpoint()
        for path in (self.risk,self.notices):
            original=path.read_bytes()
            for key in ('artifactId','artifactDigest','currentSHA256'):
                row=json.loads(original)
                row['checkpoint'][key]=222 if key=='artifactId' else 'd'*64
                path.write_text(json.dumps(row))
                self.assertFalse(r.build(self.path,ENV)['complete'])
                with self.assertRaises(ValueError):
                    h.retained_report(self.archive(),expected_run=self.expected)
            path.write_bytes(original)

    def test_restore_only_verified_successful_monitor_relations(self):
        risk=self.tracked_publication()
        blob=self.archive()
        repo=h.REPOSITORY
        artifact={'id':99,'created_at':dt.datetime.now(dt.timezone.utc).isoformat(),'expired':False,
                  'digest':'sha256:'+hashlib.sha256(blob).hexdigest(),'workflow_run':{'id':1}}
        run={'id':1,'event':'schedule','path':'.github/workflows/security-checks.yml','status':'completed',
             'conclusion':'success','head_branch':'main','head_repository':{'id':11,'full_name':repo},
             'head_sha':'a'*40,'run_attempt':2}
        target=self.path.with_name('restored.json')
        def restore():
            responses={'actions/artifacts?name=security-monitor-state&per_page=10':{'artifacts':[artifact]},
                       '':{'default_branch':'main','id':11},'actions/runs/1':run,'actions/artifacts/99/zip':blob}
            def fetch(args,**kw):
                row=responses[args[-1].removeprefix('repos/'+repo).lstrip('/')]
                return row if isinstance(row,bytes) else json.dumps(row).encode()
            with patch.dict(os.environ,{'GITHUB_REPOSITORY':repo,'GITHUB_RUN_ID':'10'}), \
                 patch('sys.argv',['restore',str(target)]),patch('subprocess.check_output',side_effect=fetch):
                runpy.run_path(str(ROOT/'scripts/restore-security-monitor.py'),run_name='__main__')
        restore()
        self.assertEqual(json.loads(target.read_bytes())['verifiedIssueBindings'],risk['issueBindings'])
        target.unlink()
        with patch.dict(run,conclusion='failure'):
            restore();self.assertFalse(target.exists())
        with patch.dict(run,run_attempt=3),self.assertRaises(ValueError):restore()
        with patch.dict(artifact,digest='sha256:'+'3'*64),self.assertRaises(ValueError):restore()
        self.assertFalse(target.exists())

class API(FakeGitHub):
    def request(self,path,method='GET',payload=None):
        if method=='GET' and path.startswith('issues/'):
            return copy.deepcopy(next(i for i in self.issues if i['number']==int(path.split('/')[1])))
        return super().request(path,method,payload)

class NotificationTests(unittest.TestCase):
    def setUp(self):
        self.now=dt.datetime.now(dt.timezone.utc);self.api=API()
        self.report={'checkedAt':self.now.isoformat(),'healthy':False,'status':'latest-run-failed','runId':1}
        self.review={'sourceVerified':True,'grantsRiskException':False}
    def sync(self):return n.synchronize(self.report,self.api,source_review=self.review,env=ENV,apply=True,now=self.now)
    def test_create_deduplicate_recovery_and_reopen_only_health_issue(self):
        self.assertEqual(self.sync()['action'],'create');self.assertEqual(self.sync()['action'],'unchanged')
        self.report.update(status='healthy',healthy=True)
        self.assertEqual(self.sync()['action'],'recover');self.assertEqual(self.api.issues[0]['state'],'closed')
        self.assertEqual(self.sync()['action'],'unchanged')
        self.report.update(status='delayed',healthy=False);self.sync()
        self.assertEqual(len(self.api.issues),1);self.assertEqual(self.api.issues[0]['state'],'open')
    def test_unchanged_failure_reminds_only_after_24_hours(self):
        self.sync();self.now+=dt.timedelta(hours=12);self.report['checkedAt']=self.now.isoformat()
        self.assertEqual(self.sync()['action'],'unchanged')
        self.now+=dt.timedelta(hours=12);self.report['checkedAt']=self.now.isoformat();self.sync()
        self.assertEqual(len(self.api.comments),1);self.sync();self.assertEqual(len(self.api.comments),1)
    def test_comment_success_patch_failure_retries_without_duplicate_comment(self):
        self.sync();self.report['status']='delayed';self.api.fail_patch=True
        with self.assertRaises(RuntimeError):self.sync()
        self.api.fail_patch=False;self.sync();self.assertEqual(len(self.api.comments),1)
    def test_foreign_or_unapproved_report_cannot_write(self):
        self.review['sourceVerified']=False
        with self.assertRaises(ValueError):self.sync()
        self.assertEqual(self.api.calls,[])
    def test_vulnerability_issue_is_never_touched(self):
        self.api.issues=[{'number':7,'state':'open','body':'<!-- myterm-security-risk:v1 -->',
                          'user':{'login':'github-actions[bot]'}}]
        self.sync();self.assertEqual(self.api.issues[0]['state'],'open')
        self.assertTrue(all(not call[0].startswith('issues/7') for call in self.api.calls))

if __name__=='__main__':unittest.main()
