"""Synthetic release/feed transitions. No external connections."""
import base64
import copy
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from rdp_fixture import native
from test_native_applicability import ROOT, a, sample, use

IDENTIFIER = 'GHSA-aaaa-bbbb-cccc'


def reference(policy, edit=None):
    def add(report, _):
        current = report['rdpCoverage']['current-source']
        item = next(c for c in current['components'] if c.get('verifiedCommit'))
        version = item['version']
        evidence = dict(release='b'*64, changeLog='c'*64, publishedAt=report['checkedAt'],
                        tag=version, commit=item['verifiedCommit'], feed=item['feedDigest'], lookup=[404,404])
        item['releaseReferences'][version] = [IDENTIFIER]
        item['pendingReferences'][IDENTIFIER] = version
        item['unpublished'][IDENTIFIER] = evidence
        origin = 'native-rdp/'+item['component']
        record = dict(name=item['component'], archive=item['sha256'], notice=native.digest(evidence), origin=origin)
        f = dict(id=IDENTIFIER, component=item['repository'], version=version, scope='current-source',
                 status='needs-review', matchBasis='unknown-range', severity='unknown', fixedVersion=None,
                 url=f"https://github.com/{item['repository']}/releases/tag/{version}",
                 queryComplete=True, dependencyPaths=[origin], nativeRecord=record,
                 evidenceStatus='release-reference-without-public-advisory')
        report['findings'].append(f)
        if edit:
            edit(report, item, f)
    return sample(policy, add)


class PublicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = use.configuration(ROOT)

    def test_only_a_reference_warns_without_erasing_the_finding(self):
        r = reference(self.policy)
        native.validate(r)
        row = r['riskTriage']['rows'][-1]
        self.assertEqual((row['issueAction'],row['releaseEffect'],row['priority']),('candidate','warn','normal'))
        self.assertEqual(row['disposition'],'native-unpublished')
        self.assertFalse(a.blocking(r,merge_gate=True))
        self.assertTrue(a.blocking(r))  # no release purpose
        decisions = use.release_rows(r,r['riskTriage'],{'stage':'candidate'},ROOT)
        self.assertEqual(decisions[-1]['classification'],'awaiting-native-publication')
        self.assertFalse(a.unresolved_after_decisions(r,r['findings'],dict(nonBlockingFindings=decisions)))
        self.assertEqual(r['findings'][-1]['status'],'needs-review')
        self.assertNotIn('acceptedRisk',r['findings'][-1])
        for stage in ('deploy','publish'):
            with self.assertRaises(ValueError):
                use.release_rows(r,r['riskTriage'],{'stage':stage},ROOT)

    def test_incomplete_conflicting_changed_or_published_never_inherits(self):
        def changed(report, item, f):
            item['unpublished'][IDENTIFIER]['lookup'][1] = 200
        for edit in [changed, lambda r,i,f: i['observations'].update({IDENTIFIER:'f'*64}),
                     lambda r,i,f: i['releaseReferences'].update({'8.0.0':[IDENTIFIER]}),
                     lambda r,i,f: i['pendingReferences'].clear(),
                     lambda r,i,f: i.update(verifiedCommit='1'*40),
                     lambda r,i,f: f.update(impact=dict(status='affected')),
                     lambda r,i,f: f.update(evidenceStatus=None, severity='high', matchBasis='version-only'),
                     lambda r,i,f: f.update(fixedVersion='9.0.1'),
                     lambda r,i,f: f.update(queryComplete=False),
                     lambda r,i,f: f.update(dependencyPaths=['another-input']),
                     lambda r,i,f: f.update(url='https://example.invalid/'),
                     lambda r,i,f: f.update(severity='low')]:
            with self.subTest(line=edit.__code__.co_firstlineno):
                r = reference(self.policy,edit)
                self.assertNotIn('nativeProof',r['riskTriage']['rows'][-1])
                self.assertTrue(a.blocking(r,merge_gate=True))

    def test_current_origin_cannot_be_reassigned_to_a_historical_release(self):
        r = reference(self.policy,lambda report, source, f: f.update(scope='released-app'))
        self.assertNotIn('nativeProof',r['riskTriage']['rows'][-1])
        with self.assertRaisesRegex(ValueError,'untracked upstream release reference'):
            native.validate(r)

    def test_changed_evidence_rejected_on_readback(self):
        r = reference(self.policy)
        for field in ('feed','changeLog','commit','release','tag','lookup'):
            alt = copy.deepcopy(r)
            item = next(c for c in alt['rdpCoverage']['current-source']['components'] if c.get('verifiedCommit'))
            item['unpublished'][IDENTIFIER][field]='mutated'
            with self.subTest(field=field),self.assertRaises(ValueError):
                native.validate(alt)
        r['coverageGaps'] = ['fixture']
        self.assertEqual(use.decisions(r,ROOT),{})

    def test_collector_accepts_only_signed_same_version_bare_references(self):
        repo='fixture/native'
        version='7.1.1'
        body='## CVE\n\n* https://github.com/'+repo+'/security/advisories/'+IDENTIFIER
        release=dict(tag_name=version, immutable=True, draft=False, prerelease=False, published_at='2026-01-01T00:00:00Z', body=body)
        receipt=dict(repository=repo, version=version, verifiedCommit='d'*40, feedDigest='b'*64,
                     releaseReferences={version:[IDENTIFIER]}, pendingReferences={IDENTIFIER:version})
        def gh(path):
            self.assertIn(receipt['verifiedCommit'],path)
            data=('# 2026-01-01 Version '+version+'\n\n'+body).encode()
            return dict(type='file', encoding='base64',content=base64.b64encode(data).decode('ascii'),size=len(data))
        with patch.object(native,'advisory_status',return_value=404) as status:
            self.assertIn(IDENTIFIER,native.publication_evidence(gh,{},[release],receipt))
            self.assertEqual(status.call_count,2)
            for delta in [dict(immutable=False),dict(body=body+' affected'),dict(body=body+'\n'+body),
                          dict(body=body.replace(repo,'other/repo'))]:
                self.assertFalse(native.publication_evidence(gh,{},[dict(release,**delta)],receipt))
            self.assertFalse(native.publication_evidence(gh,{},[release],dict(receipt,pendingReferences={IDENTIFIER:'7.1.2'})))
            status.return_value=200
            with self.assertRaises(ValueError):
                native.publication_evidence(gh,{},[release],receipt)
        for state in ['published','withdrawn']:
            self.assertEqual(native.release_references([release],version,[dict(ghsa_id=IDENTIFIER,state=state)])[1],{})

    def test_lookup_failure_is_not_a_missing_advisory(self):
        for code, exit_code, payload in [(404,1,'404'),(403,1,'403'),(404,0,'404'),(500,1,'404'),(404,1,'403')]:
            response = SimpleNamespace(returncode=exit_code,stdout=(
                'HTTP/2.0 '+str(code)+'\r\n\r\n'+json.dumps(dict(status=payload,message='Not Found'))).encode())
            with patch.object(native.subprocess,'run',return_value=response):
                if (code,exit_code,payload)==(404,1,'404'):
                    self.assertEqual(native.advisory_status('fixture',IDENTIFIER),404)
                else:
                    with self.assertRaises(ValueError):
                        native.advisory_status('fixture',IDENTIFIER)
