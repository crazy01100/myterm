"""Synthetic release/feed transitions. No external connections."""
import base64
from email.message import Message
import io
import runpy
import subprocess
import urllib.error
import copy
import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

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

    def test_cli_requires_matching_status_outcome_and_exit(self):
        for code, exit_code, payload in [(404,0,'not-found'), (200,0,'published'), (403,1,'http'),
                                         (404,1,'not-found'), (500,0,'not-found'), (404,0,'published')]:
            response = SimpleNamespace(returncode=exit_code, stdout=json.dumps(
                dict(status=code, result=payload)).encode())
            with patch.object(native.subprocess,'run',return_value=response):
                path='repos/example/project/security-advisories/'+IDENTIFIER
                if (code,exit_code,payload) in [(404,0,'not-found'),(200,0,'published')]:
                    self.assertEqual(native.advisory_status(path,IDENTIFIER),code)
                else:
                    with self.assertRaisesRegex(ValueError,'repository advisory HTTP '+str(code)):
                        native.advisory_status(path,IDENTIFIER)

    def test_sanitized_diagnostics(self):
        for payload in (b'not-json',b'{"status":403,"result":"private response"}'):
            response=SimpleNamespace(returncode=1,stdout=payload,stderr=b'private header')
            with patch.object(native.subprocess,'run',return_value=response):
                with self.assertRaisesRegex(ValueError,'global advisory') as caught:
                    native.advisory_status('advisories/'+IDENTIFIER,IDENTIFIER)
                self.assertNotIn('private',str(caught.exception))
        with patch.object(native.subprocess,'run',side_effect=subprocess.TimeoutExpired('private',45)):
            with self.assertRaisesRegex(ValueError,'global advisory timeout'):
                native.advisory_status('advisories/'+IDENTIFIER,IDENTIFIER)


class PublicAdvisoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reader = runpy.run_path(str(ROOT/'scripts/security-public-advisory.py'))

    def response(self,code,body,*,extra=None,url=None,kind='application/json'):
        path='repos/fixture/public/security-advisories/'+IDENTIFIER
        target='https://api.github.com/'+path
        headers=Message()
        headers['Content-Type']=kind
        if extra:
            headers[extra[0]]=extra[1]
        error=urllib.error.HTTPError(url or target,code,'private',headers,io.BytesIO(body))
        opener=Mock()
        opener.open.side_effect=error
        result=self.reader['check'](path,opener)
        opener.open.assert_called_once()
        req=opener.open.call_args.args[0]
        self.assertEqual(req.get_method(),'GET')
        self.assertEqual(req.full_url,target)
        self.assertFalse(req.has_header('Authorization'))
        return result

    def test_refusals_only_report_fixed_signals_and_block(self):
        for code, message, extra, reason in [
                (403, 'private failure', ('X-RateLimit-Remaining','0'), 'quota-exhausted'),
                (403, 'API rate limit exceeded for private client', None, 'rate-limit'),
                (403, 'You have exceeded a secondary rate limit.', None, 'secondary-rate-limit'),
                (403, 'Resource not accessible by integration', None, 'access-denied'),
                (429, 'private server', ('Retry-After','30'), 'retry-after'),
                (403, 'private failure', None, 'http')]:
            with self.subTest(reason=reason):
                status, result = self.response(code, json.dumps({'message':message}).encode(), extra=extra)
                self.assertEqual((status, result), (code, reason))
                reply = SimpleNamespace(returncode=1, stdout=json.dumps(
                    dict(status=status, result=result)).encode())
                with patch.object(native.subprocess, 'run', return_value=reply) as call:
                    with self.assertRaises(ValueError) as caught:
                        native.advisory_status('repos/example/project/security-advisories/'+IDENTIFIER, IDENTIFIER)
                    self.assertEqual(str(caught.exception),f'repository advisory HTTP {code} ({reason})')
                    call.assert_called_once()
        self.assertEqual(self.response(403, b'{"message":"Not Found","status":404}'), (403,'http'))
        self.assertEqual(self.response(403, b'broken json'), (403,'http'))

    def test_only_explicit_absence_and_public_identity(self):
        missing=b'{"message":"Not Found","status":"404"}'
        self.assertEqual(self.response(404,missing),(404,'not-found'))
        self.assertEqual(self.response(200,json.dumps(dict(ghsa_id=IDENTIFIER)).encode()),(200,'published'))
        for code in (301,302,401,403,429,500,502,503):
            self.assertEqual(self.response(code,missing),(code,'http'))
        for bad in [b'', b'{}', b'{"message":"Not Found"}', b'{"message":"Not Found","status":403}',
                    b'{"status":404,"status":404,"message":"Not Found"}',
                    b'{"status":404,"message":"Not Found","errors":["denied"]}']:
            self.assertNotEqual(self.response(404,bad),(404,'not-found'))
        self.assertEqual(self.response(404,missing,extra=('Retry-After','5'))[1],'headers')
        self.assertEqual(self.response(404,missing,extra=('Content-Length','998'))[1],'length')
        self.assertEqual(self.response(404,missing,kind='text/plain')[1],'headers')
        self.assertEqual(self.response(404,missing,url='https://example.invalid/')[1],'http')
        self.assertEqual(self.response(200,b'{"ghsa_id":"different"}')[1],'payload')

    def test_only_public_routes_and_no_redirection_or_retries(self):
        opener=Mock()
        for path in ['repos/test/../security-advisories/'+IDENTIFIER,
                     'advisories/'+IDENTIFIER+'?debug=1', 'https://example.invalid/',
                     'repos/test/project/issues', 'advisories/not-an-id']:
            with self.assertRaises(ValueError):
                self.reader['check'](path,opener)
        opener.open.assert_not_called()
        self.assertIsNone(self.reader['NoRedirects']().redirect_request(None,None,301,None,None,None))
        opener.open.side_effect=TimeoutError('private details')
        self.assertEqual(self.reader['check']('advisories/'+IDENTIFIER,opener),(0,'timeout'))
        opener.open.assert_called_once()
