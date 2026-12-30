"""Only local synthetic metadata. Exercise both consumers of the evidence."""
import copy
import io
import json
from pathlib import Path
import unittest
import zipfile
from unittest.mock import patch

from test_monitor_merge_scope import a, report_for
from rdp_fixture import with_rdp, native

use = a.project_applicability().native_applicability()
ROOT = Path(__file__).resolve().parents[2]


def sample(policy, change=None):
    report=with_rdp(report_for())
    report['sourceReview']={'sourceVerified':True}
    current=report['rdpCoverage']['current-source']
    findings=report['findings']
    for rule in policy['reviews']:
        src=next(item for item in current['components'] if item['component']==rule['component'])
        src.setdefault('observations',{})[rule['id']]=rule['notice']
        evidence=dict(name=rule['component'],archive=src['sha256'],notice=rule['notice'],origin='native-rdp/'+rule['component'])
        findings.append(dict(id=rule['id'],scope='current-source',component=src['repository'],
                             version=src['version'],nativeRecord=evidence,status='needs-review',severity='high',
                             url='https://example.invalid/',queryComplete=True,matchBasis='unknown-range',
                             dependencyPaths=[evidence['origin']]))
    if change:
        change(report,findings[0])
    raw=next(row for row in report['collectionEvidence']['collectors'] if row['collector']=='app-source')
    raw['findings']=[a.risk_projection(f) for f in findings]
    use.record(report,ROOT)
    report['riskTriage']=a.risk_triage().build(report,ROOT)
    return report


class NativeUseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy=use.configuration(ROOT)

    def test_exact_evidence_does_not_erase_or_accept_risks(self):
        report=sample(self.policy)
        original=copy.deepcopy(report['findings'])
        self.assertTrue(all(not f.get('acceptedRisk') for f in report['findings']))
        self.assertTrue(all(r.get('nativeProof') for r in report['riskTriage']['rows']))
        self.assertTrue(all(r['issueAction']=='candidate' for r in report['riskTriage']['rows']))
        self.assertFalse(a.blocking(report,merge_gate=True))
        self.assertTrue(a.blocking(report)) # no authenticated release context
        rows=use.release_rows(report,report['riskTriage'],dict(stage='candidate'),ROOT)
        self.assertEqual(len(rows),len(report['findings']))
        self.assertFalse(a.unresolved_after_decisions(report,report['findings'],dict(nonBlockingFindings=rows)))
        self.assertEqual(native.validate(report),native.digest(report['rdpCoverage']))
        self.assertEqual(original,report['findings'])

    def test_unreviewed_notice_even_with_same_title_cannot_inherit(self):
        def extra(report,f):
            report['findings'].append(dict(f,id='GHSA-aaaa-bbbb-cccc'))
        r=sample(self.policy,extra)
        self.assertTrue(a.blocking(r,merge_gate=True))
        self.assertNotIn('nativeProof',r['riskTriage']['rows'][-1])

    def test_openssl_prerequisites_are_separate_and_bound_to_the_reviewed_inputs(self):
        reviews=[r for r in self.policy['reviews'] if r['component']=='OpenSSL']
        self.assertTrue(reviews)
        for rule in reviews:
            def change(report,_):
                f=next(f for f in report['findings'] if f['id']==rule['id'])
                f['nativeRecord']['notice']='0'*64
                rows=report['rdpCoverage']['current-source']['components']
                next(c for c in rows if c['component']=='OpenSSL')['observations'][rule['id']]='0'*64
            with self.subTest(advisory=rule['id']):
                report=sample(self.policy,change)
                decisions=report['rdpCoverage']['current-source']['applicability']['decisions']
                missing={r['id'] for r in reviews}-{r['id'] for r in decisions}
                self.assertEqual(missing,{rule['id']})
                self.assertTrue(a.blocking(report,merge_gate=True))
        original=use.read
        source='Native/RDP/recipe/ssl.sh'
        with patch.object(use,'inputs',return_value=self.policy['binding']), \
             patch.object(use,'read',side_effect=lambda root,n:b'changed' if n==source else original(root,n)):
            with self.assertRaisesRegex(ValueError,'entry point changed'):
                use.configuration(ROOT)

    def test_no_missing_or_mixed_delivery_authority(self):
        r=sample(self.policy)
        for stage in ('publish','deploy'):
            with self.assertRaises(ValueError):
                use.release_rows(r,r['riskTriage'],dict(stage=stage),ROOT)
        # Prior release never inherits current-source proof, even for an identical ID.
        old=sample(self.policy,lambda r,f:f.update(scope='released-app'))
        self.assertNotIn('nativeProof',old['riskTriage']['rows'][0])

    def test_unknown_changed_incomplete_and_concrete_stay_blocked(self):
        for edit in (dict(queryComplete=False),dict(version='99.9.9'),dict(severity='unknown'),
                     dict(impact=dict(status='affected')),dict(dependencyPaths=['other']),
                     dict(evidenceStatus='release-reference-without-public-advisory')):
            r=sample(self.policy,lambda _,f:f.update(edit))
            self.assertNotIn('nativeProof',r['riskTriage']['rows'][0])
            self.assertTrue(a.blocking(r,merge_gate=True),edit)
        def new_notice(report,f):
            f['nativeRecord']['notice']='a'*64
            for c in report['rdpCoverage']['current-source']['components']:
                if c['component']==f['nativeRecord']['name']:
                    c['observations'][f['id']]='a'*64
        self.assertTrue(a.blocking(sample(self.policy,new_notice),merge_gate=True))

    def test_proofs_and_original_rows_must_survive_reverification(self):
        original=sample(self.policy)
        for mutation in ('source','missing','withdrawn','receipt','duplicate','reclassified'):
            r=copy.deepcopy(original)
            coverage=r['rdpCoverage']['current-source']
            if mutation=='source':
                coverage['sourceDigest']='0'*64
            elif mutation=='missing':
                del coverage['applicability']
            elif mutation=='withdrawn':
                for item in coverage['components']:
                    item.pop('observations',None)
            elif mutation=='receipt':
                coverage['applicability']['policy']='a'*64
            elif mutation=='duplicate':
                rows=next(c['findings'] for c in r['collectionEvidence']['collectors'] if c['collector']=='app-source')
                rows.append(rows[0])
            else:
                r['riskTriage']['rows'][0]['nativeProof']['finding']='0'*64
            self.assertTrue(a.blocking(r,merge_gate=True),mutation)

    def test_reusable_capability_without_an_advisory_allowlist_in_code(self):
        p=dict(capabilities={'sample-feature':dict(kind='not-built',disabled=['WITH_SAMPLE'],reason='disabled')},
               build=dict(features={'WITH_SAMPLE':'OFF'}))
        rule=dict(component='Fixture',notice='x',requires=['sample-feature'])
        record=dict(name='Fixture',notice='x')
        self.assertEqual(use.prerequisite(rule,p,record)['kind'],'not-built')
        for value in ('ON',None):
            p['build']['features']['WITH_SAMPLE']=value
            self.assertIsNone(use.prerequisite(rule,p,record))

    def test_runtime_source_and_build_receipt_change_revoke_the_review(self):
        for key in ('sourceDigest','desktopInputs','consumerDigest'):
            with patch.object(use,'inputs',return_value={**self.policy['binding'],key:'0'*64}):
                with self.assertRaises(ValueError):
                    use.configuration(ROOT)
        changed=copy.deepcopy(self.policy)
        changed['build']['inputs']['guest.sb']='0'*64
        original=use.read
        with patch.object(use,'read',side_effect=lambda r,n:json.dumps(changed).encode() if n==use.CONFIG else original(r,n)):
            with self.assertRaises(ValueError):
                use.configuration(ROOT)

    def test_authenticated_archive_cannot_supply_different_features(self):
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,'w') as z:
            info=zipfile.ZipInfo('MyTerm.app/Contents/Resources/Desktop.json')
            info.external_attr=0o100644<<16
            z.writestr(info,json.dumps(dict(inputs=self.policy['binding']['desktopInputs'],features={},build='1')))
        data=buf.getvalue()
        with self.assertRaisesRegex(ValueError,'signed desktop conditions'):
            use.delivery(ROOT,data,use.sha(data),'1')
        with self.assertRaisesRegex(ValueError,'signed ZIP changed'):
            use.delivery(ROOT,data,'0'*64,'1')

    def test_unrelated_expanded_review_does_not_change_native_merge_scope(self):
        report=sample(self.policy)
        other=dict(id='GHSA-aaaa-dddd-eeee',component='Fixture',scope='development',severity='high',
                   version='1.0.0',status='affected',url='https://example.invalid',fixedVersion=None,
                   impact={'status':'affected'})
        report['findings'].append(other)
        expanded=next(c for c in report['collectionEvidence']['collectors'] if c['collector']=='expanded-toolchain')
        expanded['findings'].append(a.risk_projection(other))
        report['findings']=a.merge_findings(report['findings'])
        use.record(report,ROOT)  # The dispatcher records evidence after merging all collectors.
        report['riskTriage']=a.risk_triage().build(report,ROOT)
        self.assertTrue(any(r['releaseEffect']=='block' for r in report['riskTriage']['rows']))
        self.assertFalse(a.blocking(report,merge_gate=True))
        self.assertTrue(a.blocking(report))

    def test_receipt_requires_applicability_even_if_findings_removed(self):
        report=sample(self.policy)
        report['findings'].clear()
        del report['rdpCoverage']['current-source']['applicability']
        with self.assertRaisesRegex(ValueError,'application evidence missing'):
            native.validate(report)

    def test_every_delivery_finding_needs_independent_proof(self):
        report=sample(self.policy)
        current=report['rdpCoverage']['current-source']
        delivery=copy.deepcopy(current)
        del delivery['applicability']
        delivery['components']=[x for x in delivery['components'] if x['component'] in native.RUNTIME]
        items=native.inventory(native.source()[0])
        delivery['inventoryDigest']=native.digest(sorted(items,key=native.digest))
        report['rdpCoverage']['delivery-app']=delivery
        copy_rows=[dict(f,scope='delivery-app') for f in report['findings']]
        report['findings'].extend(copy_rows)
        raw=next(c for c in report['collectionEvidence']['collectors'] if c['collector']=='app-source')
        raw['findings'].extend(map(a.risk_projection,copy_rows))
        use.record(report,ROOT)
        native.validate(report)
        triage=a.risk_triage().build(report,ROOT)
        ctx=dict(stage='publish',nativeArchive='fixture',build='123',assetHashes={'fixture':'b'*64},
                 nativeDelivery=dict(archive='b'*64,build='123',policy=use.digest(self.policy)))
        self.assertEqual(len(use.release_rows(report,triage,ctx,ROOT)),len(copy_rows)*2)
        ctx['nativeDelivery']['archive']='f'*64
        with self.assertRaises(ValueError):
            use.release_rows(report,triage,ctx,ROOT)
        delivery['components'][0]['version']='1.0.0'
        with self.assertRaises(ValueError):
            native.validate(report)
