"""Synthetic version candidates and two-phase publication; no exploit inputs."""
import base64
import copy
import datetime as dt
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import zlib
from unittest.mock import patch

from test_security_issues import ENV, confirm_fixture
from test_monitor_integration import ReadbackGitHub

ROOT=Path(__file__).resolve().parents[2]
def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/f'{name}.py')
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

t=load('security-risk-triage');a=load('security-audit');s=load('sync-security-issues')
m=load('sync-security-monitor-status');receipt=load('security-monitor-receipt');release=load('security-release-policy')


class MonitorStateTests(unittest.TestCase):
    def test_legacy_encoding_and_visible_utf8_limit(self):
        codec = m.monitor_state
        state = {'checkedAt': 'fixture', 'notices': ['公告']}
        raw = json.dumps(state, sort_keys=True).encode()
        legacy = base64.urlsafe_b64encode(raw).decode()
        visible = '可讀內容'
        original = codec.ISSUE_MARKER + '\n<!-- myterm-monitor-state:' + legacy + ' -->\n' + visible
        self.assertEqual(codec.issue_body(state, visible), original)
        self.assertEqual(codec.read_state(original), state)
        with patch.object(codec, 'MAX_BODY_BYTES', len(original.encode())):
            self.assertEqual(codec.issue_body(state, visible), original)
            with self.assertRaises(ValueError):
                codec.issue_body(state, visible * 10)

    def test_bounded_decode_requires_one_complete_stream(self):
        codec = m.monitor_state
        raw = b'{"sample":"short data"}'
        packed = zlib.compress(raw)
        def body(data):
            return codec.ISSUE_MARKER + '\n' + codec.STATE_PREFIX + codec.COMPRESSED + base64.b64encode(data).decode() + codec.END
        with patch.object(codec, 'MAX_STATE_BYTES', len(raw)):
            self.assertEqual(codec.read_state(body(packed)), json.loads(raw))
            for data in [packed[:-1], packed + b'x', packed + packed, zlib.compress(raw + b' ')]:
                with self.subTest(data=data), self.assertRaises(ValueError):
                    codec.read_state(body(data))
        for invalid in [body(packed).replace('v2:', 'v3:'), body(packed) + '\n' + body(packed),
                        body(packed).replace('zlib:', 'zlib:!')]:
            with self.subTest(body=invalid), self.assertRaises(ValueError):
                codec.read_state(invalid)


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        cfg=self.root/'Config/Security';cfg.mkdir(parents=True)
        for name in ('risk-triage.json','node-tools.json','vendor-notices.json','supplier-notice-cursor.json','exceptions.json','release-decisions.json'):
            (cfg/name).write_bytes((ROOT/'Config/Security'/name).read_bytes())
        self.policy=json.loads((cfg/'risk-triage.json').read_text())
        # Exercise notice expiry with a synthetic fixture, independent of live
        # preannouncements being retired after an official security release.
        self.policy['preannouncements']=[{'id':'1'*64,'source':'node-blog',
            'url':'https://nodejs.org/en/blog/vulnerability/synthetic-security-release',
            'contentSHA256':'2'*64,'articleSHA256':'3'*64,'feedSHA256':'4'*64,'runtime':'node',
            'runtimeVersion':json.loads((cfg/'node-tools.json').read_text())['nodeVersion']}]
        (cfg/'risk-triage.json').write_text(json.dumps(self.policy))
        f={'id':'CVE-2026-107496','component':'OpenSSL','scope':'development','version':'3.5.9',
           'status':'needs-review','severity':'low','queryComplete':True,'matchBasis':'version-only',
           'url':'https://openssl-library.org/news/secjson/cve-2026-107496.json',
           'fixedVersion':'3.5.10','dependencyPaths':['node-runtime/openssl'],
           'environmentObservations':[{'environment':'ci','origin':'node-runtime/openssl','versions':['3.5.9']}]}
        self.r={'schemaVersion':1,'checkedAt':dt.datetime.now(dt.timezone.utc).isoformat(),'scanStatus':'complete',
                'errors':[],'coverageErrors':[],'coverageGaps':[],'releaseTag':'v1.10.1','findings':[f],
                'sourceReview':{'sourceVerified':True,'grantsRiskException':False,'policySHA256':'a'*64,'checkoutCommit':'b'*40},
                'observedEnvironment':'ci','observedOrigins':['node-runtime/openssl'],
                'toolchainCoverage':{'checksComplete':True},'packageMonitoring':{'queriesComplete':True},
                'vendorNotices':{'checksComplete':True,'changes':[],'sources':[],'requiresNoticeReview':False}}
        version = self.policy['preannouncements'][0]['runtimeVersion']
        self.r['runtimeAdvisories'] = {'node': {'status': 'complete', 'sources': [
            {'origin': 'node-runtime/node', 'version': version}]}}
        self.rebuild();self.api=ReadbackGitHub()
    def rebuild(self):
        f=copy.deepcopy(self.r['findings']);self.r['rawFindings']=f
        self.r.update(applicabilityReviews=[],supplierFixReviews=[],projectApplicabilityReviews=[],projectApplicabilityProofs=[])
        self.r['collectionEvidence']={'schemaVersion':1,'baselineCommit':'22c3361bd0cce52086527a979ae61c3201d93763',
            'collectors':[{'collector':c,'status':'complete','findings':[]} for c in
                          ['app-source','npm-project','python-verifier','actions-repository','released-app']]+
                         [{'collector':'expanded-toolchain','status':'complete','findings':copy.deepcopy(f)}]}
        self.r['riskTriage']=t.build(self.r,self.root)
    def save(self):return m.synchronize(self.r,self.api,apply=True,environ=ENV,root=self.root)
    def issues(self):return s.synchronize(self.r,self.api,True,ENV,root=self.root)
    def seed(self):
        f=self.r['findings'][0];title,body=s.fmt.render(s.digest([f[k] for k in ('id','component','scope')]),f,self.r)
        self.api.issues.append({'number':198,'state':'open','title':title,'body':body,'user':{'login':s.BOT}})
    def promote(self):
        self.policy['projectRisks']=[{**{k:self.r['findings'][0][k] for k in ('id','component','scope')},
                                     'status':'unresolved-critical','reason':'Verified signing consumer accepts affected input'}]
        (self.root/t.CONFIG).write_text(json.dumps(self.policy));self.rebuild()
        confirm_fixture(self.root,self.r,self.r['findings'][0])

    def bind_legacy(self,key):
        # Existing bot-owned issue from before positive-use classification.
        finding=self.r['findings'][0]
        title,body=s.fmt.render(key,finding,self.r)
        issue=self.api.request('issues','POST',{'title':title,'body':body})
        out={}
        s.record_binding(self.r,issue,out,t,self.policy,s.binding_index(self.r,t,self.policy))
        return out

    def test_raw_observation_retained_and_not_accepted_or_inapplicable(self):
        before=copy.deepcopy(self.r);rows=t.candidates(self.r,self.root)
        self.assertEqual(len(rows),1);self.assertEqual(self.r,before)
        self.assertFalse(self.r['riskTriage']['grantsRiskException']);self.assertNotIn('acceptedRisk',rows[0]['finding'])
    def test_complete_version_only_new_tool_finding_routes_without_new_id_rule(self):
        self.r['findings'][0].update(id='CVE-2099-11111',severity='high');self.rebuild()
        self.assertEqual(len(t.candidates(self.r,self.root)),1)

    def runtime_report(self, level='medium', component='CPython'):
        runtime=load('security-runtime-advisories')
        roles=('python-runtime','security-tools')
        inventory={'environment':'ci','coverage':[{'id':'python','status':'inventoried','evidence':[
            {'role':role,'component':name,'vendorVersion':version} for role in roles
            for name,version in [('python','3.12.16'),('python-implementation','cpython')]]},
            {'id':'node','status':'inventoried','evidence':[
                {'role':'node-runtime','component':'node','vendorVersion':'24.24.0'}]}]}
        identifier='CVE-2099-765432'
        if component=='CPython':
            advisory={'id':identifier,'database_specific':{'severity':level},
                'affected':[{'ranges':[{'type':'GIT','repo':'https://github.com/python/cpython'}]}]}
            result=runtime.scan_python(inventory,lambda _:{'sha':'a'*40},lambda *_:{'vulns':[advisory]})
        else:
            records={'1.json':{'cve':[identifier],'vulnerable':'24.x','patched':'>=24.25.0','severity':level}}
            with patch.object(runtime,'node_records',return_value=('b'*40,records)):
                result=runtime.scan_node(inventory,None)
        collector=result['collector']
        self.r['runtimeAdvisories']={collector:result}
        self.r['findings']=a.merge_findings(result['findings'])
        self.r['observedOrigins']=[o['origin'] for o in result['sources']]
        self.r['originCoverage']={o:{'collector':collector,'closureEligible':False} for o in self.r['observedOrigins']}
        self.r['toolchainCoverage']['coverage']=[{'id':collector,'checksComplete':True}]
        self.rebuild()
        self.r['collectionEvidence']['collectors'][-1]['findings']=[a.risk_projection(f) for f in result['findings']]
        self.r['riskTriage']=t.build(self.r,self.root)
        return self.r['riskTriage']['rows'][0]

    def test_runtime_initial_gate_and_release_require_matching_low_or_moderate_evidence(self):
        ctx={'stage':'candidate','version':'1.11.0','build':'20261112000100',
             'checkoutCommit':'b'*40,'observedEnvironment':'ci'}
        with patch.object(release,'verify_sources',return_value='f'*64),patch.object(release,'action_assets'), \
                patch.object(release,'npm_asset'),patch.object(release,'active_preannouncement_ids',return_value=set()):
            for component in ('CPython','Node.js'):
                for level in ('low',' MEDIUM ','HIGH','critical',None):
                    with self.subTest(component=component,level=level):
                        eligible=level in ('low',' MEDIUM ')
                        row=self.runtime_report(level,component)
                        self.assertEqual(row['disposition'],'candidate' if eligible else 'individual')
                        decision=release.classify(self.r,ctx,root=self.root)
                        self.assertEqual(len(decision['nonBlockingFindings']),int(eligible))
                        with (patch.object(a,'ROOT',self.root),patch.object(a,'pip_applicability'),
                              patch.object(a,'openssl_supplier'),patch.object(a,'project_applicability'),
                              patch.object(a,'supplier_notices')):
                            self.assertEqual(a.blocking(self.r),not eligible)

    def test_runtime_does_not_borrow_another_origins_evidence(self):
        for fault in ('raw','missing','origin','level','text','digest','query','ambiguous','partial','baseline','impact'):
            self.runtime_report()
            rt=self.r['runtimeAdvisories']['python']
            if fault=='raw':self.r['collectionEvidence']['collectors'][-1]['findings'][1]['severity']='high'
            if fault=='missing':rt['severityEvidence'].pop()
            if fault=='origin':rt['sources'][1]['version']='3.12.14'
            if fault=='level':rt['severityEvidence'][1]['severity']='unknown'
            if fault=='text':rt['severityEvidence'][1]['rawSeverity']='high'
            if fault=='digest':rt['severityEvidence'][1].pop('advisorySHA256')
            if fault=='query':rt['findings'][1]['queryComplete']=False
            if fault=='ambiguous':rt['findings'][0]['matchBasis']='unresolved-version'
            if fault=='partial':rt['status']='failed'
            if fault=='baseline':self.r['collectionEvidence']['collectors'][1]['findings']=self.r['findings']
            if fault=='impact':self.r['findings'][0]['impact']={'status':'suspected-applicable'}
            with self.subTest(fault=fault):
                row=t.build(self.r,self.root)['rows'][0]
                self.assertEqual(row['disposition'],'individual')
                if fault=='impact':self.assertEqual(row['releaseEffect'],'block')

    def alias_report(self, ident):
        self.runtime_report(None)
        rt = self.r['runtimeAdvisories']['python']
        rule = self.policy['cpythonAliases'][ident]
        for proof in rt['severityEvidence']:
            proof.update(id=ident, cve=rule['cve'], version='3.12.16', severity='low',
                         cnaSource='https://github.com/CVEProject/cvelistV5/tree/main/cves/2026/'
                                   +rule['cve'].split('-')[-1][:-3]+'xxx/'+rule['cve']+'.json',
                         cnaSHA256='b'*64, aliasSHA256='c'*64, psfBlobSHA256='d'*64,
                         psfSHA256=rule['psfSHA256'], rating={'baseSeverity':'LOW'})
        for f in rt['findings']:
            f.update(id=ident, severity='low', url='https://osv.dev/vulnerability/'+ident)
        self.r['findings'] = a.merge_findings(rt['findings'])
        self.rebuild()
        self.r['collectionEvidence']['collectors'][-1]['findings'] = [a.risk_projection(f) for f in rt['findings']]
        return t.build(self.r,self.root)['rows'][0]

    def test_psf_alias_does_not_downgrade_http_or_absorb_missing_platform_proof(self):
        http = self.alias_report('PSF-2026-47')
        self.assertEqual((http['disposition'], http['releaseEffect']), ('individual', 'block'))
        self.assertEqual(self.alias_report('PSF-2026-49')['disposition'], 'individual')
        for i in (48,50,51,53,55):
            row = self.alias_report('PSF-2026-'+str(i))
            self.assertEqual(row['disposition'], 'candidate')
            if i == 53:
                self.assertIn('CVE-2026-124249', row['reason'])
                self.assertIn('#267', row['reason'])
            rt = self.r['runtimeAdvisories']['python']
            rt['severityEvidence'][0]['aliasSHA256'] = 'f'*64
            self.assertEqual(t.build(self.r,self.root)['rows'][0]['disposition'], 'individual')

    def test_psf_alias_concurrent_ids_do_not_transfer_twice(self):
        self.alias_report('PSF-2026-53')
        rt = self.r['runtimeAdvisories']['python']
        rt['findings'].append(dict(rt['findings'][0], id='CVE-2026-124249'))
        self.assertEqual(t.build(self.r,self.root)['rows'][0]['disposition'], 'individual')

    def test_runtime_reclassification_preserves_full_transfer_and_reopen_protocol(self):
        self.policy['preannouncements']=[]
        (self.root/t.CONFIG).write_text(json.dumps(self.policy))
        self.r.update(trackingVersion=1,priorIssueBindings={},gateEvaluation={'purpose':'monitor'})
        key=self.runtime_report(None)['key']
        self.api.issues=[{'number':183,'state':'open','title':'monitor',
                          'body':m.render(m.snapshot(self.r,self.root)),'user':{'login':s.BOT}}]
        self.assertEqual(self.issues(),[])
        out=self.bind_legacy(key)
        self.r['priorIssueBindings']=out
        original=self.api.issues[1]
        self.assertEqual(self.runtime_report()['originalIssue'],original['number'])
        with self.assertRaises(ValueError):self.issues()
        self.assertEqual(original['state'],'open')
        self.save()
        after={}
        changes=s.synchronize(self.r,self.api,True,ENV,root=self.root,bindings_out=after)
        self.assertEqual(changes[0]['action'],'transfer-candidate')
        self.assertEqual(original['state_reason'],'not_planned')
        self.assertEqual(self.issues(),[])
        self.r['priorIssueBindings']=after
        self.assertEqual(self.runtime_report('high')['disposition'],'individual')
        self.save();self.issues()
        self.assertEqual(original['state'],'closed')
        self.promote();self.save();self.issues()
        self.assertEqual(original['state'],'open')
        self.assertEqual(original['number'],out[key]['number'])
        self.assertEqual(len(self.api.issues),2)
    def test_original_collectors_and_app_never_inherit_tool_candidate(self):
        for scope in ('current-source','delivery-app','released-app'):
            with self.subTest(scope=scope):
                self.r['findings'][0]['scope']=scope;self.rebuild()
                self.assertEqual(t.candidates(self.r,self.root),[])
        self.r['findings'][0]['scope']='development';self.rebuild()
        self.r['collectionEvidence']['collectors'][1]['findings']=copy.deepcopy(self.r['findings'])
        self.r['riskTriage']=t.build(self.r,self.root);self.assertEqual(t.candidates(self.r,self.root),[])
    def test_three_high_risk_classifications_stay_individual(self):
        self.assertEqual({r['id'] for r in self.policy['retainIndividual']},
                         {'GHSA-8gc5-j5rx-235r','GHSA-qrxm-fqhp-jwvm','GHSA-xjj6-f33q-929c'})
        for rule in self.policy['retainIndividual']:
            self.r['findings'][0].update(rule);self.rebuild()
            self.assertEqual(t.candidates(self.r,self.root),[])
    def test_existing_individual_risk_cannot_be_dropped_from_policy(self):
        self.policy['retainIndividual'].pop()
        (self.root/t.CONFIG).write_text(json.dumps(self.policy))
        with self.assertRaises(ValueError):t.build(self.r,self.root)
    def test_unresolved_version_is_not_candidate(self):
        self.r['findings'][0]['matchBasis']='unresolved-version';self.rebuild()
        self.assertEqual(t.candidates(self.r,self.root),[])
    def test_cross_environment_or_unobserved_origin_rejected(self):
        for change in ('env','origin','version'):
            r=copy.deepcopy(self.r)
            if change=='env':r['findings'][0]['environmentObservations'][0]['environment']='local'
            if change=='origin':r['observedOrigins']=[]
            if change=='version':r['findings'][0]['version']='9.0'
            with self.subTest(change=change),self.assertRaises(ValueError):t.build(r,self.root)
    def test_missing_or_modified_triage_cannot_suppress_risk(self):
        self.r['riskTriage']['rows']=[]
        with self.assertRaises(ValueError):t.verify(self.r,self.root)
    def test_concrete_impact_stays_individual_and_blocks(self):
        self.promote();row=self.r['riskTriage']['rows'][0]
        self.assertEqual(row['disposition'],'individual');self.assertEqual(row['releaseEffect'],'block')
    def test_existing_positive_impact_annotation_not_downgraded(self):
        self.r['findings'][0]['impact']={'status':'affected'};self.rebuild()
        self.assertEqual(self.r['riskTriage']['rows'][0]['releaseEffect'],'block')
    def test_cannot_close_before_saved_aggregate(self):
        self.seed()
        with self.assertRaises(ValueError):self.issues()
        self.assertEqual(self.api.issues[0]['state'],'open')
    def test_transfer_deduplicates_then_reopens_same_issue_on_concrete_risk(self):
        self.seed();self.save();actions=self.issues()
        self.assertEqual(actions[0]['action'],'transfer-candidate')
        self.assertEqual(self.api.issues[0]['state_reason'],'not_planned')
        self.assertTrue(t.owned_transfer(s.fmt.parse_issue(self.api.issues[0])))
        comments=len(self.api.comments)
        self.assertEqual(self.save()['action'],'unchanged');self.assertEqual(self.issues(),[])
        self.assertEqual(len(self.api.comments),comments)
        self.promote();self.save();self.issues()
        self.assertEqual(self.api.issues[0]['state'],'open');self.assertEqual(len(self.api.issues),2)
    def test_large_update_reads_legacy_state_and_retries_without_losing_history(self):
        self.seed()
        self.save()
        aggregate = self.api.issues[1]
        old_body = aggregate['body']
        old_finding = copy.deepcopy(self.r['findings'][0])
        self.assertNotIn('v2:zlib:', old_body)
        self.r['findings'][0]['title'] = 'ordinary observation ' * 3200
        self.rebuild()
        self.api.fail_patch = True
        with self.assertRaises(RuntimeError):
            self.save()
        self.assertEqual(aggregate['body'], old_body)
        with self.assertRaises(ValueError):
            self.issues()
        self.assertEqual(self.api.issues[0]['state'], 'open')

        self.api.fail_patch = False
        self.assertEqual(self.save()['action'], 'update')
        self.assertIn('v2:zlib:', aggregate['body'])
        self.assertLessEqual(len(aggregate['body'].encode()), 60_000)
        expected = self.r['findings'][0]
        state = m.monitor_state.read_state(aggregate['body'])
        self.assertCountEqual(state['candidates'][0]['observationHistory'], [old_finding, expected])
        self.assertEqual(t.require_saved(self.r, self.api, self.root), aggregate['number'])
        self.assertEqual(self.save()['action'], 'unchanged')
        self.assertEqual(len(self.api.comments), 1)
        state['candidates'][0]['finding'] = old_finding
        aggregate['body'] = m.render(state)
        with self.assertRaises(ValueError):
            self.issues()
        self.assertEqual(self.api.issues[0]['state'], 'open')

    def test_new_candidate_uses_aggregate_without_individual_issue(self):
        self.save();self.assertEqual(self.issues(),[]);self.assertEqual(len(self.api.issues),1)
    def test_altered_aggregate_cannot_close_risk(self):
        self.seed();self.save();self.api.issues[1]['body']='unrecognized content'
        with self.assertRaises(ValueError):self.issues()
        self.assertEqual(self.api.issues[0]['state'],'open')
    def test_aggregate_failure_preserves_issue_and_retry_is_idempotent(self):
        self.seed();self.save();self.api.fail_patch=True
        with self.assertRaises(RuntimeError):self.issues()
        self.assertEqual(self.api.issues[0]['state'],'open')
        comments=len(self.api.comments);self.api.fail_patch=False;self.issues()
        self.assertEqual(len(self.api.comments),comments);self.assertEqual(self.api.issues[0]['state'],'closed')
    def test_candidate_not_observed_is_retained_not_marked_fixed(self):
        self.seed();self.save();self.issues();self.r['findings']=[];self.rebuild();self.save();self.issues()
        self.assertTrue(t.owned_transfer(s.fmt.parse_issue(self.api.issues[0])))
        self.assertIn('CVE-2026-107496',self.api.issues[1]['body'])
    def test_new_version_updates_aggregate_without_reopening(self):
        self.seed();self.save();self.issues()
        f=self.r['findings'][0];f['version']='3.5.10';f['environmentObservations'][0]['versions']=['3.5.10'];self.rebuild()
        self.save();self.issues();self.assertEqual(self.api.issues[0]['state'],'closed')
        self.assertIn('3.5.10',self.api.issues[1]['body'])
    def test_complete_preannouncement_only_and_changed_detail_fails_closed(self):
        notice=copy.deepcopy(self.policy['preannouncements'][0]);self.assertTrue(t.preannouncement(notice,self.r,self.root))
        notice['contentSHA256']='0'*64;self.assertFalse(t.preannouncement(notice,self.r,self.root))
        notice=copy.deepcopy(self.policy['preannouncements'][0]);self.r['errors']=['source unavailable']
        self.assertFalse(t.preannouncement(notice,self.r,self.root))
    def test_release_classifies_candidate_and_preannouncement_without_editing_findings(self):
        self.r['vendorNotices']['changes']=[copy.deepcopy(self.policy['preannouncements'][0])]
        self.r['vendorNotices']['requiresNoticeReview']=True
        self.rebuild();before=copy.deepcopy(self.r)
        ctx={'stage':'candidate','version':'1.11.0','build':'20261112000100',
             'checkoutCommit':'b'*40,'observedEnvironment':'ci'}
        with patch.object(release,'verify_sources',return_value='f'*64),patch.object(release,'action_assets'),patch.object(release,'npm_asset'):
            decision=release.classify(self.r,ctx,root=self.root)
            self.assertEqual(len(decision['nonBlockingFindings']),1)
            self.assertEqual(decision['unreviewedNotices'],[])
            self.assertEqual(decision['preannouncements'][0]['classification'],'awaiting-details')
            self.assertEqual(self.r,before)
            self.r['vendorNotices']['changes'][0]['contentSHA256']='0'*64
            changed=release.classify(self.r,ctx,root=self.root)
            self.assertEqual(len(changed['unreviewedNotices']),1)
            self.assertEqual(changed['preannouncements'],[])
    def test_article_mismatch_missing_notice_or_runtime_prevents_release_classification(self):
        notice = copy.deepcopy(self.policy['preannouncements'][0])
        self.r['vendorNotices'].update(changes=[notice], requiresNoticeReview=True)
        self.rebuild()
        ctx = {'stage': 'candidate', 'version': '1.11.1', 'build': '20261203120000',
               'checkoutCommit': 'b'*40, 'observedEnvironment': 'ci'}
        with patch.object(release,'verify_sources',return_value='f'*64), patch.object(release,'action_assets'), patch.object(release,'npm_asset'):
            for field in ('articleSHA256', 'feedSHA256'):
                changed = {**notice, field: '0'*64}
                self.r['vendorNotices']['changes'] = [changed]
                result = release.classify(self.r, ctx, root=self.root)
                self.assertEqual(result['unreviewedNotices'], [changed])
                self.assertFalse(result['preannouncements'])
            for changes in ([], [notice, notice]):
                self.r['vendorNotices']['changes'] = changes
                with self.assertRaisesRegex(ValueError, 'required preannouncement'):
                    release.classify(self.r, ctx, root=self.root)
            self.r['vendorNotices']['changes'] = [notice]
            self.r['runtimeAdvisories']['node']['sources'][0]['version'] = '24.0.0'
            with self.assertRaisesRegex(ValueError, 'runtime evidence'):
                release.classify(self.r, ctx, root=self.root)
            self.r['vendorNotices']['checksComplete'] = False
            with self.assertRaises(ValueError):
                release.classify(self.r, ctx, root=self.root)

    def test_release_refuses_concrete_delivery_risk_even_if_candidate_before(self):
        self.promote()
        ctx={'stage':'candidate','version':'1.11.0','build':'20261112000100',
             'checkoutCommit':'b'*40,'observedEnvironment':'ci'}
        with patch.object(release,'verify_sources',return_value='f'*64),patch.object(release,'action_assets'),patch.object(release,'npm_asset'):
            with self.assertRaisesRegex(ValueError,'Concrete project delivery risk'):
                release.classify(self.r,ctx,root=self.root)
    def test_failed_scan_does_not_reopen_transferred_or_create_duplicate(self):
        self.seed();self.save();self.issues()
        self.r.update(scanStatus='failed',errors=['required query failed'],publicationMode='additive')
        self.rebuild();self.save()
        with self.assertRaises(ValueError):self.issues()
        self.assertEqual(self.api.issues[0]['state'],'closed')
    def test_candidate_history_survives_feed_absence_and_repeated_restore(self):
        self.save();self.r['findings']=[];self.rebuild();self.save()
        self.assertEqual(self.save()['action'],'unchanged')
        self.assertIn('CVE-2026-107496',self.api.issues[0]['body'])
    def test_missing_candidate_digest_rejects_complete_receipt(self):
        from rdp_fixture import with_rdp
        with_rdp(self.r)
        env={'GITHUB_ACTIONS':'true','GITHUB_REPOSITORY':'crazy01100/myterm',
             'GITHUB_REF':'refs/heads/main','GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_SHA':'b'*40,
             'GITHUB_RUN_ID':'1','GITHUB_RUN_ATTEMPT':'1','SCAN_OUTCOME':'success',
             'RISK_ISSUES_OUTCOME':'success','NOTICE_ISSUES_OUTCOME':'success'}
        path=self.root/'report.json';path.write_text(json.dumps(self.r))
        h=hashlib.sha256(path.read_bytes()).hexdigest()
        for n in ('security-issues-result.json','security-monitor-status-result.json'):
            (self.root/n).write_text(json.dumps({'applied':True,'reportSHA256':h}))
        self.assertFalse(receipt.build(path,env)['complete'])
        expected=t.digest(t.candidate_payload(self.r))
        for n in ('security-issues-result.json','security-monitor-status-result.json'):
            (self.root/n).write_text(json.dumps({'applied':True,'reportSHA256':h,'candidateDigest':expected}))
        self.assertTrue(receipt.build(path,env)['complete'])
    def stage_inputs(self, count=1):
        codec = m.monitor_state
        self.r.update(trackingVersion=1, monitorStateVersion=1, priorIssueBindings={})
        prior = m.snapshot(self.r, self.root)
        self.previous = {**copy.deepcopy(self.r), 'verifiedIssueBindings':{}}
        self.previous.pop('monitorStateVersion')
        self.api.issues = [dict(number=183, user={'login':s.BOT}, state='open',
                                body=m.render(prior), title='monitor')]
        self.env = dict(ENV, GITHUB_REPOSITORY=codec.REPO, GITHUB_RUN_ID='7',
                        GITHUB_RUN_ATTEMPT='2', GITHUB_SHA='b'*40, MONITOR_SNAPSHOT_ID='91')
        self.path = self.root/codec.REPORT
        if count > 1:
            sample = self.r['findings'][0]
            self.r['findings'] = [dict(sample, id=f'CVE-2099-{10000+i}') for i in range(count)]
            self.rebuild()
        self.path.write_bytes(codec.encode(self.r))

    def checkpoint(self, prepare):
        return m.synchronize(self.r, self.api, apply=not prepare, environ=self.env,
                             root=self.root, previous=self.previous, report_path=self.path, prepare=prepare)

    def upload(self):
        import io
        import zipfile
        codec = m.monitor_state
        files = {n:(self.root/n).read_bytes() for n in codec.STAGED}
        fp = io.BytesIO()
        with zipfile.ZipFile(fp, 'w', compression=zipfile.ZIP_DEFLATED) as z:
            for name, data in files.items():
                z.writestr(name, data)
        b = fp.getvalue()
        meta = dict(id=91, name='monitor-snapshot-7-2', expired=False, size_in_bytes=len(b),
                    workflow_run=dict(id=7, head_sha='b'*40, head_branch='main'),
                    digest='sha256:'+codec.sha(b))
        return meta, b, files

    def apply_checkpoint(self, meta, blob):
        request = self.api.request
        def read(path, *args, **kw):
            if path == 'actions/artifacts/91':
                return meta
            return request(path, *args, **kw)
        with patch.object(self.api, 'request', side_effect=read), \
                patch('subprocess.run', return_value=type('Download', (), {'stdout':blob})()):
            return self.checkpoint(False)

    def test_bounded_dashboard_round_trip_and_no_timestamp_churn(self):
        self.stage_inputs(500)
        codec = m.monitor_state
        old_body = self.api.issues[0]['body']
        self.assertEqual(self.checkpoint(True)['action'], 'prepared')
        self.assertEqual(self.api.issues[0]['body'], old_body)
        self.assertFalse(self.api.comments)
        meta, b, files = self.upload()
        self.assertEqual(json.loads(files[codec.ARCHIVE])['legacyBody'], old_body)
        self.assertEqual(self.apply_checkpoint(meta, b)['action'], 'update')
        current = json.loads(files[codec.CURRENT])
        self.assertEqual(len(t.candidate_payload(json.loads(files[codec.REPORT]))), 500)
        self.assertNotIn('candidates', current['status'])
        self.assertIn('500', current['summary'])
        self.assertLess(len(current['summary'].encode()), 10000)
        self.assertEqual(t.require_saved(self.r, self.api, self.root, current=current), 183)
        with self.assertRaises(ValueError):
            t.require_saved(self.r, self.api, self.root)
        self.previous = {**copy.deepcopy(self.r), 'verifiedMonitorState':current,
                         'verifiedIssueBindings':{}}
        self.r['checkedAt'] = dt.datetime.now(dt.timezone.utc).isoformat()
        self.path.write_bytes(codec.encode(self.r))
        wrote = len(self.api.comments)
        self.checkpoint(True)
        meta2, b2, files2 = self.upload()
        self.assertNotIn('legacyBody', json.loads(files2[codec.ARCHIVE]))
        self.assertFalse(json.loads(files2[codec.ARCHIVE])['previousObservations'])
        self.assertEqual(self.apply_checkpoint(meta2, b2)['action'], 'unchanged')
        self.assertEqual(len(self.api.comments), wrote)

    def test_wrong_upload_or_attempt_never_changes_issues(self):
        self.stage_inputs()
        self.checkpoint(True)
        meta, b, files = self.upload()
        original = copy.deepcopy(self.api.issues)
        for change in [dict(id=92), dict(name='monitor-snapshot-7-1'), dict(expired=True),
                       dict(digest='sha256:'+'a'*64), dict(size_in_bytes=len(b)+1),
                       dict(workflow_run={**meta['workflow_run'],'head_sha':'c'*40})]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.apply_checkpoint({**meta,**change}, b)
        for name in files:
            with self.subTest(file=name), self.assertRaises(ValueError):
                m.monitor_state.verify_upload(meta, b, {**files,name:b'{}'},
                                              m.monitor_state.run_identity(self.env),91)
        self.assertEqual(self.api.issues, original)
        self.assertFalse(self.api.comments)

    def test_failed_collector_or_substituted_migration_does_not_publish(self):
        self.stage_inputs()
        self.previous['verifiedIssueBindings'] = {}
        bad = copy.deepcopy(self.previous)
        bad['findings'][0]['severity'] = 'unknown'
        with self.assertRaises(ValueError):
            m.previous_state(self.api.issues[0], bad)
        with self.assertRaises(ValueError):
            m.previous_state(self.api.issues[0], None)
        self.r.update(errors=['fixture'], scanStatus='failed')
        self.rebuild()
        with self.assertRaises(ValueError):
            self.checkpoint(True)
        self.assertFalse((self.root/m.monitor_state.CURRENT).exists())

    def test_changed_dashboard_or_missing_rows_blocks_transfer(self):
        self.stage_inputs()
        self.checkpoint(True)
        meta, b, files = self.upload()
        self.apply_checkpoint(meta, b)
        current = json.loads(files[m.monitor_state.CURRENT])
        for issue_change in [{'number':481}, {'body':current['summary']+'extra'}, {'state':'closed'}]:
            with self.subTest(change=issue_change), patch.dict(self.api.issues[0],issue_change), \
                    self.assertRaises(ValueError):
                t.require_saved(self.r, self.api, self.root, current=current)
        with self.assertRaises(ValueError):
            t.require_saved(self.r, self.api, self.root, projection=(self.policy,[]), current=current)
        with self.assertRaises(ValueError):
            self.issues()

    def test_recovery_only_when_fresh_summary_matches_interrupted_write(self):
        self.stage_inputs(3)
        self.checkpoint(True)
        meta, b, _ = self.upload()
        self.apply_checkpoint(meta,b)
        comments = len(self.api.comments)
        # The Issue was updated, but the run never produced a successful receipt.
        self.checkpoint(True)
        meta, b, _ = self.upload()
        self.assertEqual(self.apply_checkpoint(meta, b)['action'],'unchanged')
        self.assertEqual(len(self.api.comments),comments)
        self.api.issues[0]['body'] += 'unrelated edit'
        with self.assertRaisesRegex(ValueError, 'differs from both'):
            self.checkpoint(True)

    def test_rotation_keeps_unreviewed_notice_but_archives_departing_observation(self):
        self.stage_inputs(3)
        notice = {'source':'python-blog','id':'a'*64,'contentSHA256':'b'*64,
                  'title':'Pending','url':'https://blog.python.org/2099/fixture.html'}
        self.r['vendorNotices']['changes'] = [notice]
        codec=m.monitor_state
        self.path.write_bytes(codec.encode(self.r))
        self.checkpoint(True)
        meta, b, files = self.upload()
        self.apply_checkpoint(meta,b)
        self.previous = {**copy.deepcopy(self.r),'verifiedIssueBindings':{},
                         'verifiedMonitorState':json.loads(files[codec.CURRENT])}
        self.r['vendorNotices']['changes'] = []
        removed = self.r['findings'].pop()
        self.rebuild()
        self.path.write_bytes(codec.encode(self.r))
        self.checkpoint(True)
        meta, b, files = self.upload()
        cur = json.loads(files[codec.CURRENT])
        self.assertIn(notice, cur['status']['notices'])
        self.assertNotIn(removed['id'], cur['summary'])
        hist = json.loads(files[codec.ARCHIVE])
        self.assertEqual([r['finding']['id'] for r in hist['previousObservations']], [removed['id']])
        self.assertNotIn('legacyBody',hist)
        self.assertEqual(self.apply_checkpoint(meta,b)['action'],'update')
        self.assertEqual(t.require_saved(self.r,self.api,self.root,current=cur),183)

    def test_snapshot_must_precede_both_publications(self):
        workflow = (ROOT/'.github/workflows/security-checks.yml').read_text()
        for first, second in [('--prepare','id: snapshot'),('id: snapshot','id: notice_issues'),
                              ('id: notice_issues','id: risk_issues')]:
            self.assertLess(workflow.index(first), workflow.index(second))
        self.assertEqual(workflow.count('steps.snapshot.outputs.artifact-id'), 2)
        self.assertEqual(workflow.count('build/security-monitor-current.json'), 2)
        self.assertEqual(workflow.count('build/security-monitor-history.json'), 1)
        self.assertNotIn('actions: write', workflow)

    def test_monitor_order_saves_candidates_before_closing_and_receipt(self):
        text=(ROOT/'.github/workflows/security-checks.yml').read_text()
        self.assertLess(text.index('id: notice_issues'),text.index('id: risk_issues'))
        self.assertIn('NOTICE_ISSUES_OUTCOME: ${{ steps.notice_issues.outcome }}',text)
        self.assertIn('if [[ "$NOTICE_ISSUES_OUTCOME" != "success" ]]; then args+=(--reopen-applicability-only); fi',text)
    def test_candidate_gate_does_not_remove_raw_results(self):
        before=copy.deepcopy(self.r['findings'])
        with patch.object(a,'ROOT',self.root),patch.object(a,'pip_applicability'),patch.object(a,'openssl_supplier'),patch.object(a,'project_applicability'),patch.object(a,'supplier_notices'):
            self.assertFalse(a.blocking(self.r))
        self.assertEqual(self.r['findings'],before)

    def prepare_transfers(self):
        self.policy['preannouncements']=[]
        (self.root/t.CONFIG).write_text(json.dumps(self.policy))
        entries=json.loads((self.root/'Config/Security/vendor-notices.json').read_text())['sources']['node-blog']['entries']
        self.r['vendorNotices']['sources']=[{'id':'node-blog','reviewState':'reviewed','historyGap':False,
            'observedItems':len(entries),'observedDigest':hashlib.sha256(json.dumps(
                sorted((e['id'],e['contentSHA256']) for e in entries)).encode()).hexdigest()}]
        rules=t.transfer_rules(self.policy,self.root)
        self.r['findings']=[]
        for item in self.policy['reviewedTransfers']:
            paths=rules[t.identity(item)]['originVersions']
            f={k:item[k] for k in t.FIELDS}
            f.update(url='https://github.com/advisories/'+f['id'],severity='low' if item['number']==121 else 'moderate',
                     status='affected' if f['scope']=='development' else 'needs-review',
                     version=', '.join(sorted({v for versions in paths.values() for v in versions})),
                     matchBasis='version-only',queryComplete=True,dependencyPaths=list(paths),
                     environmentObservations=[{'origin':o,'environment':'ci','versions':v} for o,v in paths.items()])
            self.r['observedOrigins'].extend(paths)
            self.r['findings'].append(f)
            title,body=s.fmt.render(t.key(f),f,self.r)
            self.api.issues.append({'number':item['number'],'title':title,'body':body,'state':'open','user':{'login':s.BOT}})
        self.rebuild()
        state=m.snapshot(self.r,self.root)
        self.notice=dict(self.policy['noticeTransitions'][0]['previous'],title='Previously reviewed Node release')
        state.update(candidates=[],candidateKeys=[],notices=[self.notice])
        self.api.issues.append({'number':183,'state':'open','title':'monitor','body':m.render(state),'user':{'login':s.BOT}})
        # Only the Issue writer's external evidence check is substituted here.
        real_load=s.load
        loader=patch.object(s,'load',side_effect=lambda n:t if n=='security-risk-triage' else real_load(n))
        loader.start();self.addCleanup(loader.stop)
        p=patch.object(t,'verify_transfers')
        self.verify_transfers=p.start();self.addCleanup(p.stop)

    def test_scoped_transfer_saves_six_once_reopens_original_and_keeps_previous_snapshot(self):
        self.prepare_transfers()
        self.save()
        state=m.monitor_state.read_state(self.api.issues[-1]['body'])
        self.assertEqual({r['originalIssue'] for r in state['candidates']},{121,187,188,189,190,228})
        self.assertEqual(state['notices'],[])
        self.assertEqual(state['reviewedNotices'],[{'notice':self.notice,'reviewPR':263}])
        previous=s.fmt.parse_issue(self.api.issues[0])['finding']
        self.assertEqual(len(self.issues()),6)
        self.assertTrue(all(i['state_reason']=='not_planned' for i in self.api.issues[:-1]))
        self.assertEqual(s.fmt.parse_issue(self.api.issues[0])['candidateTransfer']['previousFinding'],previous)
        self.assertEqual(self.save()['action'],'unchanged')
        self.assertEqual(self.issues(),[])
        self.verify_transfers.assert_called_once()
        self.promote();self.save();self.issues()
        self.assertEqual([i['number'] for i in self.api.issues if i['state']=='open'],[121,183])
        self.assertEqual(len(self.api.issues),7)

    def test_scoped_transfer_rejects_wrong_original_and_modified_mapping(self):
        self.prepare_transfers()
        self.save()
        self.api.issues[0]['number']=999
        with self.assertRaises(ValueError):self.issues()
        self.api.issues[0]['number']=121
        state=m.monitor_state.read_state(self.api.issues[-1]['body'])
        state['candidates'][0]['originalIssue']=999
        self.api.issues[-1]['body']=m.render(state)
        with self.assertRaises(ValueError):self.issues()
        self.assertTrue(all(i['state']=='open' for i in self.api.issues))
        self.api.issues[-1]['number']=184
        with self.assertRaises(ValueError):self.save()

    def test_rejected_evidence_precedes_any_closure(self):
        self.prepare_transfers();self.save()
        self.verify_transfers.side_effect=ValueError('drift')
        with self.assertRaisesRegex(ValueError,'drift'):self.issues()
        self.assertTrue(all(i['state']=='open' for i in self.api.issues))
        self.r['publicationMode']='additive'
        with self.assertRaises(ValueError):self.issues()

    def test_transfer_advisory_drift_and_missing_source_reject_before_writes(self):
        self.prepare_transfers()
        helper=load('security-risk-triage')
        rows=helper.candidates(self.r,self.root)
        with patch.object(helper,'release_policy',return_value=release),patch.object(release,'verify_sources') as sources, \
                patch.object(release,'action_assets'),patch.object(release,'npm_asset'):
            for row in rows:
                with self.subTest(number=row['originalIssue']), self.assertRaisesRegex(ValueError,'advisory evidence'):
                    helper.verify_transfers([row],self.root,lambda path:{'ghsa_id':path.split('/')[-1],'description':'changed'})
            sources.side_effect=ValueError('changed source')
            with self.assertRaisesRegex(ValueError,'changed source'):
                helper.verify_transfers(rows,self.root,lambda path:self.fail('unexpected network request'))

    def test_interrupted_transfer_retries_without_duplicate_comments(self):
        self.prepare_transfers();self.save()
        request=self.api.request
        def interrupt(path,method='GET',payload=None):
            if method=='PATCH' and path=='issues/187':
                raise RuntimeError('interrupted transfer')
            return request(path,method,payload)
        with patch.object(self.api,'request',side_effect=interrupt), self.assertRaises(RuntimeError):
            self.issues()
        self.assertEqual([i['number'] for i in self.api.issues if i['state']=='closed'],[121])
        self.assertEqual(len(self.issues()),5)
        comments=[c['body'].splitlines()[0] for c in self.api.comments if 'myterm-candidate-transfer:' in c['body']]
        self.assertEqual(len(comments),6)
        self.assertEqual(len(set(comments)),6)

    def test_changed_npm_path_and_multiple_action_origins(self):
        self.prepare_transfers()
        by_num={i['number']:f for i,f in zip(self.api.issues,self.r['findings'])}
        f=by_num[190]
        f['environmentObservations'].append(dict(f['environmentObservations'][-1],versions=['9.0.8']))
        self.rebuild();self.assertEqual(len(t.candidates(self.r,self.root)),6)
        by_num[228]['dependencyPaths']=['another-tool']
        by_num[228]['environmentObservations'][0]['origin']='another-tool'
        self.r['observedOrigins'].append('another-tool')
        by_num[190]['environmentObservations'][-1]['versions']=['10.2.7']
        by_num[190]['version']+=', 10.2.7'
        self.rebuild()
        self.assertEqual({r['originalIssue'] for r in t.candidates(self.r,self.root)},{121,187,188,189})

    def test_scoped_candidates_never_get_generic_release_treatment(self):
        self.prepare_transfers()
        policy=release.policy(self.root)
        advisory={r['id']:{'ghsa_id':r['id']} for r in policy['rules']}
        for rule in policy['rules']:
            rule['advisorySHA256']=release.advisory_digest(advisory[rule['id']])
        self.assertEqual([row['originalIssue'] for row in self.r['riskTriage']['rows']
                          if row['releaseEffect']=='warn'],[228])
        with patch.object(a,'ROOT',self.root),patch.object(a,'pip_applicability'),patch.object(a,'openssl_supplier'),patch.object(a,'project_applicability'),patch.object(a,'supplier_notices'):
            self.assertTrue(a.blocking(self.r))
            self.assertFalse(a.blocking(self.r,merge_gate=True))
        self.r['deliveryInventoryDigest']=release.digest({'example':'asset'})
        ctx={'stage':'candidate','checkoutCommit':'b'*40,'observedEnvironment':'ci',
             'deliveryInventory':{'example':'asset'},'assetVerification':'verified-signatures-and-release-identity'}
        def classify():
            return release.classify(self.r,ctx,root=self.root,reader=lambda path:advisory[path.split('/')[-1]])
        with patch.object(release,'policy',return_value=policy),patch.object(release,'verify_sources',return_value='a'*64),patch.object(release,'action_assets'),patch.object(release,'npm_asset'):
            for stage in release.STAGES:
                ctx['stage']=stage
                rows=classify()['nonBlockingFindings']
                self.assertEqual(sorted(r['findingIndex'] for r in rows),list(range(6)))
                self.assertEqual([r['id'] for r in rows if r['classification']=='candidate-monitoring'],['GHSA-qxr8-q827-836c'])
                self.assertTrue(all(r['issueDisposition']=='aggregate-candidate' for r in rows))
                for f in self.r['findings'][:-1]:
                    with self.subTest(stage=stage,scope=f['scope'],id=f['id']):
                        with patch.dict(advisory[f['id']],description='changed'), self.assertRaises(ValueError):
                            classify()
                        rule=next(x for x in policy['rules'] if t.identity(x)==t.identity(f))
                        with patch.dict(rule,originVersions={}),self.assertRaises(ValueError):classify()

    def test_node_archive_does_not_consume_new_changed_or_incomplete_notices(self):
        self.prepare_transfers()
        item=self.notice
        issue=self.api.issues[-1]
        saved=m.monitor_state.read_state(issue['body'])
        for field in ('articleSHA256','feedSHA256','contentSHA256'):
            issue['body']=m.render(dict(saved,notices=[dict(item,**{field:'9'*64})]))
            self.save()
            self.assertTrue(m.monitor_state.read_state(issue['body'])['notices'])
        for change in ({'checksComplete':False},{'errors':['source unavailable']},
                       {'changes':[dict(item,contentSHA256='4'*64)]},{'sources':[]}):
            issue['body']=m.render(saved)
            with patch.dict(self.r['vendorNotices'],change):
                self.save()
                now=m.monitor_state.read_state(issue['body'])
                self.assertEqual(now['notices'],change.get('changes',[item]))
                self.assertNotIn('reviewedNotices',now)

    def general_case(self):
        # This identity and Issue number are absent from the policy.
        self.policy['preannouncements']=[]
        (self.root/t.CONFIG).write_text(json.dumps(self.policy))
        (self.root/'package-lock.json').write_bytes(b'fixture lock')
        f=self.r['findings'][0]
        f.update(id='GHSA-abcd-efgh-ijkl',component='test-tool',version='1.0.0',severity='moderate',
                 url='https://github.com/advisories/GHSA-abcd-efgh-ijkl',dependencyPaths=['tool'],
                 environmentObservations=[{'origin':'tool','versions':['1.0.0'],'environment':'ci'}])
        self.r.update(trackingVersion=1,priorIssueBindings={},gateEvaluation={'purpose':'monitor'},
                      observedOrigins=['tool','project-npm'],
                      originCoverage={'project-npm':{'collector':'npm-project','closureEligible':True},
                                      'tool':{'collector':'node','closureEligible':True}},
                      parentQueries=[{'collector':'npm-project','sources':['npm audit','GitHub global advisories'],
                                      'status':'complete','lockSHA256':hashlib.sha256(b'fixture lock').hexdigest()}])
        self.r['toolchainCoverage']['coverage']=[dict(id=k,checksComplete=True,closureEligible=True)
                                                 for k in ['npm-project','node']]
        self.rebuild()
        # Seed an existing aggregate. Its number has no relation to the new Issue.
        state=m.snapshot(self.r,self.root)
        self.api.issues=[{'number':183,'state':'open','title':'monitor','body':m.render(state),'user':{'login':s.BOT}}]
        self.assertEqual(self.issues(),[])
        self.key=t.key(f)
        request=self.api.request
        def numbered(path,method='GET',payload=None):
            item=request(path,method,payload)
            if path=='issues' and method=='POST':
                item['number']=int(self.key[:5],16)+10000
            return item
        self.api.request=numbered
        self.r['collectionEvidence']['collectors'][1]['findings']=[copy.deepcopy(f)]
        self.r['riskTriage']=t.build(self.r,self.root)
        self.assertEqual(self.r['riskTriage']['counts']['individual'],0)
        self.save()
        self.assertEqual(self.issues(),[])
        out=self.bind_legacy(self.key)
        self.original=self.api.issues[1]
        self.assertEqual(out[self.key]['number'],self.original['number'])
        self.assertEqual(out[self.key]['origins'],['project-npm','tool'])
        self.r['priorIssueBindings']=out
        self.rebuild()

    def test_unknown_tool_partially_fixed_then_promoted_reuses_same_issue(self):
        self.general_case()
        number=self.original['number']
        self.assertEqual(t.candidates(self.r,self.root)[0]['originalIssue'],number)
        with self.assertRaises(ValueError):self.issues()
        self.save()
        out={}
        actions=s.synchronize(self.r,self.api,True,ENV,root=self.root,bindings_out=out)
        self.assertEqual(actions[0]['action'],'transfer-candidate')
        self.assertEqual(self.original['state_reason'],'not_planned')
        # Retry after a successful PATCH and lost receipt.
        self.assertEqual(self.issues(),[])
        self.r['priorIssueBindings']=out
        self.promote();self.save();self.issues()
        self.assertEqual(self.original['state'],'open')
        self.assertEqual(len(self.api.issues),2)
        self.assertEqual(self.r['riskTriage']['counts']['concreteBlocks'],1)

    def test_unknown_tool_cannot_lose_an_unverified_origin(self):
        self.general_case()
        original=copy.deepcopy(self.r)
        for mode in ('partial','other-environment','absent','limited','lock','ambiguous','protected','stale'):
            self.r=copy.deepcopy(original)
            if mode=='partial':self.r['vendorNotices']['checksComplete']=False
            if mode=='other-environment':self.r['priorIssueBindings'][self.key]['environment']='local'
            if mode=='absent':self.r['observedOrigins'].remove('project-npm')
            if mode=='limited':self.r['originCoverage']['project-npm']['closureEligible']=False
            if mode=='lock':self.r['parentQueries'][0]['lockSHA256']='f'*64
            if mode=='ambiguous':self.r['findings'][0]['matchBasis']='unresolved-version'
            if mode=='protected':self.r['priorIssueBindings'][self.key]['protected']=True
            if mode=='stale':self.r['stalePreviousScan']=True
            with self.subTest(mode=mode):
                self.rebuild()
                self.assertFalse(t.candidates(self.r,self.root))

    def test_unknown_tool_respects_human_holds_and_missing_provenance(self):
        self.general_case();self.save()
        self.api.comments.append({'body':'Keep open','user':{'login':'maintainer'}})
        self.assertEqual(self.issues()[0]['action'],'needs-review')
        self.assertEqual(self.original['state'],'open')
        self.api.comments.clear()
        self.original['title']+=' changed'
        self.assertEqual(self.issues()[0]['action'],'needs-review')
        self.r['priorIssueBindings']={};self.rebuild();self.save()
        self.assertEqual(self.issues()[0]['action'],'needs-review')
        self.assertEqual(self.original['state'],'open')

    def test_notification_only_runtime_alias_keeps_gate_and_requires_both_paths(self):
        self.r.update(trackingVersion=1,priorIssueBindings={},gateEvaluation={'purpose':'monitor'})
        key=self.runtime_report('medium')['key']
        rt=self.r['runtimeAdvisories']['python']
        f=self.r['findings'][0]
        for p in rt['severityEvidence']:
            p.update(version=f['version'], cve='CVE-2099-12345', rawSeverity=None,
                     notificationOnly=True, rating={'baseScore':6.1,'baseSeverity':'MEDIUM'},
                     fixedVersion=f.get('fixedVersion'),source='OSV')
        self.r['riskTriage']=t.build(self.r,self.root)
        self.api.issues=[dict(number=183,state='open',title='monitor',body=m.render(m.snapshot(self.r,self.root)),
                             user={'login':s.BOT})]
        self.r['priorIssueBindings']=self.bind_legacy(key)
        self.r['riskTriage']=t.build(self.r,self.root)
        row=self.r['riskTriage']['rows'][0]
        self.assertEqual((row['issueAction'],row['priority'],row['releaseEffect']),('review','urgent','existing-policy'))
        self.assertEqual(row['originalIssue'],self.api.issues[1]['number'])
        self.assertTrue(a.blocking(self.r))
        with self.assertRaises(ValueError):self.issues()
        self.save()
        self.assertIn('待審，未解除發布限制', self.api.issues[0]['body'])
        self.assertEqual(self.issues()[0]['action'],'transfer-candidate')
        self.assertEqual(self.api.issues[1]['state_reason'],'not_planned')
        for field,value in [('lookupFailed',True),('severity','low'),('version','1.0.0'),('origin','other')]:
            with patch.dict(rt['severityEvidence'][1],{field:value}):
                changed=t.build(self.r,self.root)['rows'][0]
                self.assertNotIn('originalIssue',changed)
                self.assertNotEqual(changed['issueAction'],'confirmed')
                self.assertNotEqual(changed['releaseEffect'],'warn')

    def test_new_confirmed_impact_retries_failed_reopen_on_same_record(self):
        self.seed();self.save();self.issues()
        self.promote();self.save()
        self.api.fail_patch=True
        with self.assertRaises(RuntimeError):self.issues()
        count=len(self.api.comments)
        self.assertEqual(self.api.issues[0]['state'],'closed')
        self.api.fail_patch=False
        self.issues()
        self.assertEqual(len(self.api.comments),count)
        self.assertEqual(self.api.issues[0]['state'],'open')
        self.assertEqual(len(self.api.issues),2)

    def manual_history(self):
        self.general_case()
        review=load('security-source-review')
        owner=review.MAINTAINER
        meta={'full_name':review.REPOSITORY,'private':True,'default_branch':'main','owner':owner}
        when=dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        marker=(when-dt.timedelta(minutes=3)).isoformat()
        self.r['checkedAt']=when.isoformat()
        issue=self.original
        n=issue['number']
        finding=s.fmt.parse_issue(issue)['finding']
        issue['title'],issue['body']=s.fmt.render(self.key,finding,{'checkedAt':marker})
        self.r['priorIssueBindings'][self.key].update(snapshot=s.issue_fingerprint(issue),protected=True)
        closed=(when-dt.timedelta(minutes=1)).strftime('%Y-%m-%dT%H:%M:%SZ')
        issue.update(state='closed',state_reason='completed',closed_by=owner,closed_at=closed,
                     repository_url='https://api.github.com/repos/'+review.REPOSITORY)
        event=dict(event='closed',id=99,actor=owner,created_at=closed)
        self.r['findings']=[]
        self.rebuild()
        request=self.api.request
        pages=self.api.pages
        self.api.request=lambda path,*a,**kw: meta if not path else request(path,*a,**kw)
        self.api.pages=lambda path: [event] if path==f'issues/{n}/events' else pages(path)
        return event,meta

    def test_operator_completed_without_losing_previous_identity(self):
        event,meta=self.manual_history()
        previous=self.r['priorIssueBindings'][self.key]['snapshot']
        for _ in range(2):
            out={}
            self.assertEqual(s.synchronize(self.r,self.api,True,ENV,root=self.root,bindings_out=out),[])
            binding=out[self.key]
            self.assertEqual(binding['manualClosure']['previousSnapshot'],previous)
            self.assertEqual(binding['manualClosure']['eventId'],event['id'])
            self.assertEqual(binding['snapshot'],s.issue_fingerprint(self.original))
            self.assertTrue(binding['protected'])
            self.assertEqual(self.original['state'],'closed')
            m.monitor_state.binding_digest(out)
            self.r['priorIssueBindings']=out
            self.rebuild()
        # Mere recurrence is urgent. Only a new verified assessment may reopen.
        self.r['findings']=[s.fmt.parse_issue(self.original)['finding']]
        self.rebuild();self.save();self.issues()
        self.assertEqual(self.original['state'],'closed')
        self.promote();self.save();self.issues()
        self.assertEqual(self.original['state'],'open')
        self.assertEqual(len(self.api.issues),2)

    def test_operator_completion_rejects_forgery_and_out_of_order_event(self):
        event,meta=self.manual_history()
        for obj,field,value in [(self.original,'state_reason','not_planned'),(self.original,'title','other'),
                                (self.original,'body',self.original['body']+'changed'),
                                (self.original,'closed_by',{'id':1,'login':'other'}),(event,'actor',{}),
                                (event,'event','reopened'),(event,'created_at','2099-01-01T00:00:00Z'),
                                (meta,'full_name','other/repo'),(self.r,'stalePreviousScan',True)]:
            with self.subTest(field=field),patch.dict(obj,{field:value}):
                with self.assertRaises(ValueError):self.issues()
        self.assertEqual(self.original['state'],'closed')

    def test_every_collector_needs_current_use_even_with_affected_version(self):
        for scope,collector in [('current-source','app-source'),('released-app','released-app'),
                                ('github-actions','actions-repository'),('development','npm-project'),
                                ('verification-tool','python-verifier')]:
            f=self.r['findings'][0]
            f.update(scope=scope,severity='critical',status='affected')
            self.rebuild()
            collectors=self.r['collectionEvidence']['collectors']
            next(x for x in collectors if x['collector']==collector)['findings']=[copy.deepcopy(f)]
            self.r['riskTriage']=t.build(self.r,self.root)
            self.api=ReadbackGitHub()
            self.save()
            self.assertEqual(self.issues(),[])
            row=self.r['riskTriage']['rows'][0]
            self.assertEqual((row['issueAction'],row['priority'],row['releaseEffect']),('review','urgent','existing-policy'))
            self.assertIn('優先待審',self.api.issues[0]['body'])
            self.assertEqual(len(self.api.issues),1)
            confirm_fixture(self.root,self.r,f)
            self.assertEqual(self.r['riskTriage']['rows'][0]['issueAction'],'confirmed')
            self.assertEqual(self.issues()[0]['action'],'create')
            self.assertEqual(self.issues(),[])
            self.assertEqual(len(self.api.issues),2)
            (self.root/'Config/Security/impact-assessments.json').unlink()

    def test_confirmation_loses_authority_on_consumer_or_finding_change(self):
        f=self.r['findings'][0]
        confirm_fixture(self.root,self.r,f)
        for field,new in [('version','9.1.1'),('fixedVersion','9.2.0'),('severity','unknown')]:
            modified=copy.deepcopy(self.r)
            modified['findings'][0][field]=new
            if field=='version':
                modified['findings'][0]['environmentObservations'][0]['versions']=[new]
                modified['collectionEvidence']['collectors'][-1]['findings']=[modified['findings'][0]]
            row=t.build(modified,self.root)['rows'][0]
            self.assertEqual((row['issueAction'],row['releaseEffect']),('review','block'))
        (self.root/'scripts/consumer.py').write_text('changed')
        with self.assertRaises(ValueError):self.issues()
        self.rebuild()
        self.assertEqual(self.r['riskTriage']['rows'][0]['issueAction'],'review')
        self.assertEqual(self.r['riskTriage']['rows'][0]['releaseEffect'],'block')
        self.save();self.assertEqual(self.issues(),[])

    def test_unsigned_or_missing_publication_proof_cannot_open(self):
        self.r['riskTriage']['rows'][0]['issueAction']='confirmed'
        with self.assertRaises(ValueError):self.issues()
        del self.r['riskTriage']
        self.assertEqual(self.issues(),[])
        self.assertEqual(self.api.issues,[])

    def test_ambiguous_origin_never_depends_on_last_result(self):
        self.general_case()
        rows=self.r['collectionEvidence']['collectors'][-1]['findings']
        rows.append(dict(rows[0],matchBasis='unresolved-version'))
        for _ in range(2):
            row=t.build(self.r,self.root)['rows'][0]
            self.assertEqual((row['issueAction'],row['releaseEffect']),('review','existing-policy'))
            self.assertNotIn('originalIssue',row)
            rows.reverse()

    def test_different_scope_and_untrusted_issue_cannot_borrow_binding(self):
        self.general_case()
        other=copy.deepcopy(self.r['findings'][0])
        other['scope']='github-actions'
        self.r['findings'].append(other)
        self.rebuild()
        by_scope={row['finding']['scope']:row.get('originalIssue') for row in t.candidates(self.r,self.root)}
        self.assertEqual(by_scope,{'development':self.original['number'],'github-actions':None})
        self.save()
        self.original['user']['login']='other'
        with self.assertRaises(ValueError):self.issues()

    def test_same_scope_must_maintain_all_versions_and_gate_authority(self):
        self.general_case()
        self.r['collectionEvidence']['collectors'][-1]['findings'].append(dict(self.r['findings'][0],version='9.9.9'))
        with self.assertRaises(ValueError):t.build(self.r,self.root)
        self.r['gateEvaluation']['purpose']='release'
        with self.assertRaises(ValueError):t.build(self.r,self.root)

    def test_another_notice_uses_the_same_exact_review_protocol(self):
        self.prepare_transfers()
        url='https://nodejs.org/en/blog/vulnerability/synthetic-2099'
        old=dict(self.notice,url=url,id=hashlib.sha256(url.encode()).hexdigest(),articleSHA256='7'*64)
        old['contentSHA256']=hashlib.sha256((old['feedSHA256']+':'+old['articleSHA256']).encode()).hexdigest()
        fields=self.policy['noticeTransitions'][0]['previous'].keys()
        transition={'previous':{k:old[k] for k in fields},'reviewPR':9876,'reviewedContentSHA256':old['feedSHA256']}
        self.policy['noticeTransitions'].append(transition)
        (self.root/t.CONFIG).write_text(json.dumps(self.policy));self.rebuild()
        reviewed={('node-blog',old['id'],old['feedSHA256'])}
        self.assertIsNone(m.matching_transition(old,reviewed,self.r,self.policy))
        self.r['vendorNotices']['sources'][0].update(observedItems=1,
            observedDigest=hashlib.sha256(json.dumps([(old['id'],old['feedSHA256'])]).encode()).hexdigest())
        self.assertEqual(m.matching_transition(old,reviewed,self.r,self.policy),9876)
        self.assertIsNone(m.matching_transition(old,set(),self.r,self.policy))
        self.assertIsNone(m.matching_transition(dict(old,url=self.notice['url']),reviewed,self.r,self.policy))
        self.assertIsNone(m.matching_transition(dict(old,articleSHA256='5'*64),reviewed,self.r,self.policy))
        self.policy['noticeTransitions'].append(transition)
        (self.root/t.CONFIG).write_text(json.dumps(self.policy))
        with self.assertRaises(ValueError):t.configuration(self.root)

    def test_timestamps_do_not_trigger_duplicate_notifications(self):
        self.general_case();self.save()
        self.r['checkedAt']=dt.datetime.now(dt.timezone.utc).isoformat()
        calls=len(self.api.calls)
        self.assertEqual(self.save()['action'],'unchanged')
        self.assertFalse(any(call[1]!='GET' for call in self.api.calls[calls:]))
        self.assertIn('最後內容異動',self.api.issues[0]['body'])
        self.assertIn('轉入候選',self.api.comments[-1]['body'])

if __name__=='__main__':unittest.main()
