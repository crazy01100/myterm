"""Evidence-only release decisions. No external requests or vulnerability inputs."""
import copy
import datetime as dt
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

from test_release_policy import a as audit, module, r as release, ROOT

use = module('security-release-tool-use')
triage = module('security-risk-triage')


class ToolProofTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, GITHUB_ACTIONS='false')
        self.env.start()
        self.addCleanup(self.env.stop)
        self.origins = ['build/tool', 'verify/tool']
        f = dict(id='ADVISORY-example', component='example', version='1.0', scope='development',
                 matchBasis='version-only', status='needs-review', severity='info', queryComplete=True,
                 fixedVersion='1.1', url='https://example.invalid/advisory',
                 dependencyPaths=self.origins, environmentObservations=[
                    dict(origin=o, versions=['1.0'], environment='local') for o in self.origins])
        self.finding = f
        self.row = dict(findingIndex=0, identity=list(triage.identity(f)), key=triage.key(f),
                        issueAction='review', releaseEffect='existing-policy', disposition='individual')
        proof = dict(id=f['id'], severity='info', fixedVersion='1.1', version='1.0',
                     advisorySHA256='c'*64, notificationOnly=True)
        self.rule = dict(proof='operation-absent', symbol='unused_api', advisory=f['id'],
                         evidenceSHA256=use.digest(proof), reason='Verified consumer set')
        self.profile = dict(component='example', version='1.0', origins=self.origins,
                            collector='example-runtime', operations=[self.rule], absentSymbols=['unused_api'])
        self.runtime = dict(collector='example-runtime', status='complete',
                            sources=[dict(origin=o,version='1.0') for o in self.origins],
                            severityEvidence=[dict(proof,origin=o) for o in self.origins],
                            findings=[dict(f,dependencyPaths=[o],environmentObservations=[ev])
                                      for o,ev in zip(self.origins,f['environmentObservations'])])
        self.report = dict(scanStatus='complete', errors=[], sourceReview=dict(
            sourceVerified=True,localChanges=False,checkoutCommit='a'*40), observedEnvironment='local',
            observedOrigins=self.origins, findings=[f], rawFindings=[copy.deepcopy(f)],
            vendorNotices=dict(checksComplete=True), packageMonitoring=dict(queriesComplete=True),
            toolchainCoverage=dict(checksComplete=True), runtimeAdvisories={'example-runtime':self.runtime},
            collectionEvidence=dict(collectors=[dict(collector='expanded-toolchain', status='complete',
                findings=[audit.risk_projection(f) for _ in self.origins])]))
        self.tri = dict(rows=[self.row],checksComplete=True)
        self.verified = {o:dict(contentSHA256='f'*64,fileCount=5) for o in self.origins}

    def check(self):
        # Synthetic second provider. The production registry accepts only
        # independently reviewed evidence adapters.
        with patch.dict(use.PROVIDERS, {'example-runtime':lambda *a:self.verified}):
            return use.evaluate(self.report,self.tri,[self.profile],ROOT,module)

    def test_separate_advisory_and_tool_reuse_common_contract(self):
        before = copy.deepcopy(self.report)
        self.assertEqual(self.check()[0]['status'],'verified')
        self.assertEqual(self.report,before)
        self.assertEqual(use.evaluate(self.report,self.tri,[self.profile],ROOT,module)[0]['status'],'unverified')
        self.rule['advisory']='ADVISORY-other'
        self.assertEqual(self.check()[0]['status'],'unverified')

    def test_response_proof_rechecks_handler_before_each_decision(self):
        self.rule['proof']='guarded-response-framing'
        self.profile['stdlibSHA256']={p:['a'*64] for p in ('http/client.py','urllib/request.py','ssl.py')}
        # A proof from another runtime cannot authorize this transport.
        self.assertEqual(self.check()[0]['status'],'unverified')
        tools=module('python-toolchain')
        guard=tools.ResponseGuard()
        opener=Mock(process_response={'https':[guard]},handle_open={'default':[guard]})
        def check():
            return use.evaluate(self.report,self.tri,[self.profile],ROOT,lambda _:tools)[0]['status']
        with patch.object(tools,'https_opener',return_value=opener), \
             patch.object(use,'python_profile',return_value=self.verified) as verify, \
             patch.dict(use.PROVIDERS,{'example-runtime':verify}):
            self.assertEqual(check(),'verified')
            opener.process_response['https']=[object(),guard]
            self.assertEqual(check(),'unverified')
            opener.process_response['https']=[guard]
            opener.handle_open['default']=[]
            self.assertEqual(check(),'unverified')
            opener.handle_open['default']=[guard]
            del self.profile['stdlibSHA256']['urllib/request.py']
            self.assertEqual(check(),'unverified')
            self.assertNotIn('acceptedRisk',self.finding)

    def test_reverify_each_stage_ignore_injected_preview_and_keep_other_risks(self):
        r = self.report
        r.update(checkedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
                 toolUsePreview=[{'status':'verified'}])
        data = {'rules':[], 'reviewedToolUses':[self.profile]}
        source = Mock()
        source.source_check.return_value = copy.deepcopy(r['sourceReview'])
        tr = Mock()
        tr.verify.return_value = self.tri
        modules = {'security-source-review':source, 'security-risk-triage':tr,
                   'security-release-tool-use':use, 'security-sparkle-applicability':module('security-sparkle-applicability')}
        calls = Mock(return_value=self.verified)
        ctx = dict(stage='candidate',checkoutCommit='a'*40,releaseCommit='a'*40,
                   observedEnvironment='local')
        with patch.object(release,'load',side_effect=modules.__getitem__), \
             patch.object(release,'policy',return_value=data), \
             patch.object(release,'verify_sources',return_value='b'*64), \
             patch.object(release,'npm_asset'), patch.object(release,'action_assets'), \
             patch.object(release,'active_preannouncement_ids',return_value=set()), \
             patch.dict(use.PROVIDERS, {'example-runtime':calls}):
            decision = release.classify(r,ctx)
            self.assertFalse(decision['grantsRiskException'] or decision['authorizesRelease'])
            self.assertEqual(decision['nonBlockingFindings'][0]['stage'],'candidate')
            ctx.update(stage='publish')
            with self.assertRaises(ValueError):
                release.classify(r,ctx)
            ctx.update(assetVerification='verified-signatures-and-release-identity',
                       deliveryInventory=[{'name':'sample-app','version':'2'}])
            r['deliveryInventoryDigest']=release.digest(ctx['deliveryInventory'])
            self.assertEqual(release.classify(r,ctx)['nonBlockingFindings'][0]['stage'],'publish')
            ctx['stage']='deploy'
            with self.assertRaises(ValueError):
                release.classify(r,ctx)
            ctx['observedEnvironment']=r['observedEnvironment']='ci'
            for f in [self.finding,*self.runtime['findings'],*r['rawFindings']]:
                for ev in f['environmentObservations']:
                    ev['environment']='ci'
            with patch.dict(os.environ, GITHUB_ACTIONS='true'):
                self.assertEqual(release.classify(r,ctx)['nonBlockingFindings'][0]['stage'],'deploy')
                self.assertEqual(calls.call_count,4)
                calls.side_effect=ValueError('Evidence changed')
                self.assertFalse(release.classify(r,ctx)['nonBlockingFindings'])
                calls.side_effect=None
                source.source_check.return_value['checkoutCommit']='c'*40
                with self.assertRaises(ValueError):
                    release.classify(r,ctx)
            self.assertNotIn('acceptedRisk',self.finding)

    def test_missing_or_drifted_origins_and_issuer_never_qualify(self):
        for field in ('sources','severityEvidence','findings'):
            with self.subTest(field=field), patch.dict(self.runtime,{field:self.runtime[field][:1]}):
                self.assertEqual(self.check()[0]['status'],'unverified')
        for change in (dict(lookupFailed=True), dict(advisorySHA256='d'*64),dict(version='2.0')):
            with patch.dict(self.runtime['severityEvidence'][1],change):
                self.assertEqual(self.check()[0]['status'],'unverified')
        self.verified.pop(self.origins[-1])
        self.assertEqual(self.check()[0]['status'],'unverified')

    def test_untouched_gate_protections(self):
        for change in (dict(coverageGaps=['gap']),dict(errors=['offline']),dict(stalePreviousScan=True),
                       dict(publicationMode='additive'),dict(observedEnvironment='ci'),
                       dict(sourceReview=dict(sourceVerified=True,localChanges=True))):
            with patch.dict(self.report,change):
                self.assertEqual(self.check()[0]['status'],'unverified')
        for change in (dict(status='affected'),dict(acceptedRisk=True),dict(version='1.0, 1.1'),
                       dict(queryComplete=False),
                       dict(impact={'status':'suspected-applicable'}),dict(severity='critical')):
            with patch.dict(self.finding,change):
                self.assertEqual(self.check()[0]['status'],'unverified')
        for scope in ('delivery-app','current-source','released-app','github-actions'):
            with patch.dict(self.finding,scope=scope):
                self.assertEqual(self.check(),[])
        for change in (dict(issueAction='retain'),dict(issueAction='confirmed'),dict(releaseEffect='block')):
            with patch.dict(self.row,change):
                self.assertEqual(self.check(),[])
        self.report['collectionEvidence']['collectors'].append(dict(collector='app-source',status='complete',
                                                              findings=[self.finding]))
        self.assertEqual(self.check()[0]['status'],'unverified')

    def test_approval_cannot_shift_to_a_different_finding(self):
        other=dict(self.finding,id='other')
        self.report['findings'].insert(0,other)
        decision=dict(nonBlockingFindings=[dict(findingIndex=1,id=self.finding['id'],
                      key=self.row['key'],scope='development')])
        last=dict(other,id='must-still-block')
        self.report['findings'].append(last)
        self.assertEqual(audit.unresolved_after_decisions(
            self.report, [self.finding,last], decision),[last])
        decision['nonBlockingFindings'][0]['findingIndex']=0
        with self.assertRaises(ValueError):
            audit.unresolved_after_decisions(self.report,self.report['findings'],decision)

    def test_consumer_set_and_installed_source_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            scripts=root/'scripts'
            scripts.mkdir()
            (scripts/'verify.py').write_text('pass')
            before=use.consumer_digest(use.consumers(root))
            (scripts/'added.sh').write_text('python3 another.py')
            self.assertNotEqual(before,use.consumer_digest(use.consumers(root)))
            site=root/'site'
            site.mkdir()
            source=site/'sample.py'
            source.write_text('from helper import unused_api as alias')
            wheel=root/'sample.whl'
            with zipfile.ZipFile(wheel,'w') as z:
                z.write(source,source.name)
            pins=[(wheel,use.sha(wheel.read_bytes()))]
            self.assertEqual(use.installed_sources(site,pins,[])['fileCount'],1)
            with self.assertRaises(ValueError):
                use.installed_sources(site,pins,[b'unused_api'])
            source.write_text('pass')
            with self.assertRaises(ValueError):
                use.installed_sources(site,pins,[])


class CurrentEnvironmentTests(unittest.TestCase):
    def test_current_interpreters_and_installed_consumers(self):
        data=release.policy(ROOT)
        release.verify_sources(ROOT,data)
        for p in data['reviewedToolUses']:
            if p['collector']=='python':
                result=use.python_profile(ROOT,p,release.load)
                self.assertEqual(set(p['origins']),set(result))
                self.assertTrue(all(row['fileCount']>0 for row in result.values()))
