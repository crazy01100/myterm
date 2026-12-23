"""Metadata-only fixtures; no runtime installation or vulnerability payloads."""
import base64
import copy
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('runtime',ROOT/'scripts/security-runtime-advisories.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)


class RuntimeAdvisoryTests(unittest.TestCase):
    def test_archive_url_rejects_lookalike_hosts_and_paths_before_network(self):
        base='https://codeload.github.com/nodejs/security-wg/tar.gz/'+'a'*40
        with patch.object(m.urllib.request.OpenerDirector,'open',side_effect=AssertionError('Network forbidden')) as fetch:
            for url in (base.replace('codeload.github','codeloadXgithub'),
                        base.replace('github.com','githubXcom'),base.replace('tar.gz','tarXgz'),
                        base+'?x=1',base.replace('https:','http:')):
                with self.subTest(url=url),self.assertRaises(ValueError):m.get_bytes(url)
            fetch.assert_not_called()

    def inventory(self):
        return {'environment':'fixture','coverage':[
            {'id':'node','status':'inventoried','evidence':[{'component':'node','vendorVersion':'24.22.1','role':'node-runtime'}]},
            {'id':'python','status':'inventoried','evidence':[
                {'component':component,'vendorVersion':value,'role':role}
                for role in ('python-runtime','security-tools')
                for component,value in (('python','3.12.15'),('python-implementation','cpython'))]}]}

    def database(self, rows=None):
        commit='a'*40
        rows=rows or {'1.json':{'cve':['CVE-2099-1234'],'vulnerable':'24.x','patched':'^24.22.1','severity':'high'},
                      '2.json':{'cve':['CVE-2099-1235'],'vulnerable':'24.x','patched':'^24.23.0','severity':'low'}}
        contents={name:json.dumps(value).encode() for name,value in rows.items()}
        listing=[{'name':name,'path':'vuln/core/'+name,'type':'file','size':len(raw),
                  'sha':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()} for name,raw in contents.items()]
        listing.append({'name':'index.json','type':'file'})
        def archive(changes=None, link=False):
            data=io.BytesIO()
            with tarfile.open(fileobj=data,mode='w:gz') as tar:
                for name,raw in (contents if changes is None else changes).items():
                    info=tarfile.TarInfo('security-wg-'+commit+'/vuln/core/'+name)
                    if link:info.type=tarfile.SYMTYPE;info.linkname='/outside'
                    else:info.size=len(raw)
                    tar.addfile(info,None if link else io.BytesIO(raw))
            return data.getvalue()
        calls=[]
        def gh(endpoint):
            calls.append(endpoint)
            if endpoint.endswith('/commits/main'):return {'sha':commit}
            self.assertTrue(endpoint.endswith('?ref='+commit));return copy.deepcopy(listing)
        return gh,archive,contents,listing,calls

    def test_stable_ranges_respect_patch_branch_and_partial_comparators(self):
        cases=[('24.22.1','24.x',True),('24.22.1','^24.22.1',True),('24.22.0','^24.22.1',False),
               ('24.22.1','^22.23.4 || ^24.23.0',False),('24.22.1','<=10',False),
               ('10.9.0','<=10',True),('11.0.0','>10',True),('0.0.5','^0.0',True),
               ('0.0.5','^0.0.4',False),('24.22.1','~24.21.0',False),
               ('6.1.0','>=6.0.0 <6.2.0 || 5.x || 4.x',True),('24.22.1','unsupported',None)]
        for version,expression,want in cases:
            with self.subTest(expression=expression):self.assertIs(m.stable_range(version,expression),want)
        with self.assertRaises(ValueError):m.stable_range('24.22.1-rc.1','24.x')

    def test_complete_snapshot_does_not_trust_lagging_index(self):
        gh,archive,_,_,calls=self.database()
        result=m.scan_node(self.inventory(),gh,lambda _:archive())
        self.assertEqual(result['queriedRecords'],2)
        self.assertEqual([f['id'] for f in result['findings']],['CVE-2099-1235'])
        self.assertEqual(result['findings'][0]['status'],'needs-review')
        self.assertEqual(result['findings'][0]['matchBasis'],'version-only')
        self.assertFalse(result['vendorBackportsCovered']);self.assertEqual(len(calls),2)

    def test_missing_changed_or_linked_archive_record_is_rejected(self):
        gh,archive,contents,_,_=self.database()
        for raw in (archive({'1.json':contents['1.json']}),archive({**contents,'2.json':b'changed'}),archive(link=True)):
            with self.assertRaises(ValueError):m.node_records(gh,lambda _:raw)

    def test_duplicate_unknown_or_truncated_listing_cannot_claim_zero(self):
        gh,archive,_,listing,_=self.database()
        listing.append(listing[0])
        with self.assertRaises(ValueError):m.node_records(gh,lambda _:archive())
        listing.pop();listing[0]['path']='other/1.json'
        with self.assertRaises(ValueError):m.node_records(gh,lambda _:archive())
        with self.assertRaises(ValueError):m.node_records(lambda _:[])

    def test_oversized_unused_member_is_rejected_before_reading_its_body(self):
        gh,_,_,_,_=self.database()
        header=tarfile.TarInfo('unrelated-entry');header.size=129*1024*1024
        raw=gzip.compress(header.tobuf(format=tarfile.USTAR_FORMAT)+b'\0'*1024)
        with self.assertRaisesRegex(ValueError,'Expanded database archive'):
            m.node_records(gh,lambda _:raw)

    def test_unknown_range_retains_review(self):
        rows={'1.json':{'cve':['CVE-2099-1234'],'vulnerable':'unknown','patched':'unknown'}}
        gh,archive,_,_,_=self.database(rows)
        result=m.scan_node(self.inventory(),gh,lambda _:archive())
        self.assertEqual(len(result['findings']),1);self.assertEqual(result['findings'][0]['severity'],'unknown')
        self.assertEqual(result['findings'][0]['matchBasis'],'unresolved-version')

    def test_node_unknown_patch_never_establishes_a_version_match(self):
        rows={'1.json':{'cve':['CVE-2099-1234'],'vulnerable':'24.x','patched':'unknown','severity':' MEDIUM '}}
        gh,archive,_,_,_=self.database(rows)
        result=m.scan_node(self.inventory(),gh,lambda _:archive())
        self.assertEqual(result['findings'][0]['matchBasis'],'unresolved-version')
        self.assertEqual(result['findings'][0]['severity'],'moderate')
        self.assertEqual(result['severityEvidence'][0]['rawSeverity'],' MEDIUM ')
        rows['1.json'].update(vulnerable='24.x || unsupported',patched='>=24.25.0')
        gh,archive,_,_,_=self.database(rows)
        result=m.scan_node(self.inventory(),gh,lambda _:archive())
        self.assertEqual(result['findings'][0]['matchBasis'],'unresolved-version')

    def test_python_versions_are_queried_once_with_both_origins_retained(self):
        calls=[]
        def gh(endpoint):calls.append(endpoint);return {'sha':'b'*40}
        def query(url,payload):calls.append(payload);return {}
        result=m.scan_python(self.inventory(),gh,query)
        self.assertEqual(result['findings'],[]);self.assertEqual(len(result['sources']),2)
        self.assertEqual(len(calls),2);self.assertEqual(calls[1],{'commit':'b'*40})
        self.assertFalse(result['vendorBackportsCovered'])

    def python_advisory(self):
        return {'id':'PSF-2099-1','affected':[{'ranges':[{'type':'GIT','repo':'https://github.com/python/cpython'}]}]}

    def test_python_findings_preserve_scope_and_unknown_severity(self):
        result=m.scan_python(self.inventory(),lambda _: {'sha':'b'*40},lambda *a:{'vulns':[self.python_advisory()]})
        self.assertEqual(len(result['findings']),2)
        self.assertEqual({f['dependencyPaths'][0] for f in result['findings']},{'python-runtime/cpython','security-tools/cpython'})
        self.assertTrue(all(f['severity']=='unknown' and f['status']=='needs-review' for f in result['findings']))

    def psf_fixture(self):
        identifier='CVE-2099-98765'
        path='cves/2099/98xxx/'+identifier+'.json'
        vector='CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N'
        advisory=dict(self.python_advisory(),id=identifier,severity=[{'type':'CVSS_V4','score':vector}],
            database_specific={'cna_assigner':'PSF','osv_generated_from':'https://github.com/CVEProject/cvelistV5/tree/main/'+path})
        metric={'format':'CVSS','scenarios':[{'lang':'en','value':'GENERAL'}],
                'cvssV4_0':{'version':'4.0','baseScore':6.3,'baseSeverity':' MEDIUM ','vectorString':vector}}
        cna={'providerMetadata':{'orgId':m.PSF_ORG,'shortName':'PSF'},
             'affected':[{'vendor':'Python Software Foundation','product':'CPython'}],'metrics':[metric]}
        record={'dataType':'CVE_RECORD','dataVersion':'5.2','containers':{'cna':cna},
                'cveMetadata':{'cveId':identifier,'state':'PUBLISHED','assignerOrgId':m.PSF_ORG,'assignerShortName':'PSF'}}
        lookups=[]
        def gh(endpoint):
            if endpoint.startswith('repos/python/cpython/commits/v'):
                return {'sha':'b'*40 if endpoint.endswith('.15') else 'c'*40}
            self.assertEqual(endpoint,'repos/CVEProject/cvelistV5/contents/'+path)
            lookups.append(endpoint)
            raw=json.dumps(record).encode()
            return {'type':'file','path':path,'encoding':'base64','size':len(raw),
                    'content':base64.encodebytes(raw).decode(),
                    'sha':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
        return advisory,record,gh,lookups

    def test_psf_cve_evidence_reused_across_distinct_commits_without_changing_osv(self):
        row,record,gh,lookups=self.psf_fixture()
        original=copy.deepcopy(row)
        inv=self.inventory()
        inv['coverage'][1]['evidence'][2]['vendorVersion']='3.12.16'
        result=m.scan_python(inv,gh,lambda *_:{'vulns':[row]})
        self.assertEqual(row,original)
        self.assertEqual(len(lookups),1)
        self.assertEqual(len({s['upstreamCommit'] for s in result['sources']}),2)
        self.assertEqual([f['severity'] for f in result['findings']],['moderate']*2)
        self.assertTrue(all(f['matchBasis']=='version-only' for f in result['findings']))
        for proof in result['severityEvidence']:
            self.assertEqual(proof['rating']['baseScore'],6.3)
            self.assertIsNone(proof['rawSeverity'])
            self.assertEqual(proof['cnaSHA256'],hashlib.sha256(json.dumps(record).encode()).hexdigest())

    def alias_fixture(self):
        alias, record, gh, calls = self.psf_fixture()
        record['containers']['cna']['affected'][0]['versions'] = [
            dict(version='0', lessThan='3.12.17', status='affected', versionType='python')]
        ident = 'PSF-2099-2'
        alias.update(aliases=[ident], published='2025-01-01T00:00:00Z')
        psf = dict(self.python_advisory(), id=ident, aliases=[alias['id']],
                   details='Fixture', published=alias['published'])
        rule = dict(cve=alias['id'], psfSHA256=m.digest(psf), candidate=True)
        path = 'advisories/python/'+ident+'.json'
        row = copy.deepcopy(psf)
        row['affected'][0].update(versions=['v3.12.16'], database_specific={
            'source':'https://github.com/psf/advisory-database/blob/main/'+path})
        def read(endpoint):
            if not endpoint.startswith('repos/psf/'):
                return gh(endpoint)
            self.assertEqual(endpoint, 'repos/psf/advisory-database/contents/'+path)
            raw = json.dumps(psf).encode()
            return dict(type='file', path=path, encoding='base64', size=len(raw),
                        content=base64.b64encode(raw).decode(),
                        sha=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
        def query(url, payload):
            self.assertEqual(url, 'https://api.osv.dev/v1/vulns/CVE-2099-98765')
            self.assertIsNone(payload)
            return alias
        return row, alias, psf, record, calls, read, dict(rule=rule, version='3.12.16', query=query)

    def test_new_psf_branch_uses_issuer_score_without_legacy_transfer(self):
        for severity,score,expected in [('MEDIUM',6.3,'moderate'),('NONE',0,'info')]:
            row,alias,psf,record,calls,gh,args=self.alias_fixture()
            data=record['containers']['cna']
            data['affected'][0]['versions']=[dict(version='0',lessThan='3.14.12',status='affected',versionType='python'),
                dict(version='3.15.0',lessThan='3.15.4',status='affected',versionType='python')]
            metric=data['metrics'][0]['cvssV4_0']
            metric.update(baseScore=score,baseSeverity=severity)
            if not score:
                metric['vectorString']=metric['vectorString'].replace('VI:L','VI:N')
                alias['severity'][0]['score']=metric['vectorString']
            row['affected'][0]['versions']=['v3.15.3']
            level,evidence=m.python_rating(row,gh,{},version='3.15.3',query=args['query'])
            self.assertEqual(level,expected)
            self.assertEqual(evidence['fixedVersion'],'3.15.4')
            result=m.finding(row['id'],'CPython',dict(origin='security-tools/cpython',version='3.15.3'),
                             dict(environment='ci'),'https://osv.dev/vulnerability/'+row['id'],level,basis='version-only')
            self.assertEqual(result['severity'],expected)
            self.assertEqual(evidence['rating']['baseSeverity'],severity)
            self.assertTrue(evidence['notificationOnly'])
            self.assertIsNone(evidence['rawSeverity'])
            data['affected'][0]['versions'].pop()
            level,evidence=m.python_rating(row,gh,{},version='3.15.3',query=args['query'])
            self.assertTrue(evidence['lookupFailed'])
            self.assertEqual(level,'unknown')

    def test_psf_alias_reuses_evidence_and_keeps_original_observation(self):
        row, alias, psf, record, calls, gh, args = self.alias_fixture()
        original = copy.deepcopy(row)
        cache = {}
        for _ in range(2):
            severity, proof = m.python_rating(row, gh, cache, **args)
            self.assertEqual((severity, proof['cve'], proof['rawSeverity']), ('moderate', alias['id'], None))
            self.assertEqual(proof['advisorySHA256'], m.digest(original))
            self.assertEqual(proof['aliasSHA256'], m.digest(alias))
        self.assertEqual(row, original)
        self.assertEqual(len(calls), 1)
        row['aliases'].append('CVE-2099-1234')
        self.assertTrue(m.python_rating(row, gh, cache, **args)[1]['lookupFailed'])

    def test_psf_alias_drift_never_borrows_a_lower_rating(self):
        for fault in ('multiple','reverse','source','issuer','record','vector','versions','version',
                      'withdrawn','published','cna','changed','offline','level','forward'):
            row, alias, psf, record, calls, gh, args = self.alias_fixture()
            if fault == 'multiple': row['aliases'].append('CVE-2099-2222')
            if fault == 'reverse': alias['aliases'] = ['PSF-2099-1']
            if fault == 'source': row['affected'][0]['database_specific']['source'] += 'x'
            if fault == 'issuer': alias['database_specific']['cna_assigner'] = 'other'
            if fault == 'record': alias['id'] = 'CVE-2099-7777'
            if fault == 'vector': alias['severity'][0]['score'] += 'x'
            if fault == 'versions': row['affected'][0]['versions'] = []
            if fault == 'version': args['version'] = '3.12.17'
            if fault == 'withdrawn': psf['withdrawn'] = '2025-01-02T00:00:00Z'
            if fault == 'published': alias.pop('published')
            if fault == 'cna': record['containers']['cna']['affected'][0]['versions'][0]['lessThan'] = '3.12.15'
            if fault == 'changed': psf['details'] = row['details'] = 'changed'
            if fault == 'offline': args['query'] = lambda *_: (_ for _ in ()).throw(OSError('offline'))
            if fault == 'level': row['database_specific'] = {'severity':'high'}
            if fault == 'forward': row['aliases'] = []
            with self.subTest(fault=fault):
                level, proof = m.python_rating(row, gh, {}, **args)
                self.assertEqual(level, 'high' if fault == 'level' else 'unknown')
                self.assertTrue(proof['lookupFailed'])

    def test_no_lookup_for_known_level_or_untrusted_link_or_identity(self):
        for field,value,want in [('severity',' High ','high'),('severity','invalid','unknown'),
                ('osv_generated_from','https://example.invalid/advisory','unknown'),('cna_assigner','other','unknown')]:
            row,_,gh,calls=self.psf_fixture()
            row['database_specific'][field]=value
            result=m.scan_python(self.inventory(),gh,lambda *_:{'vulns':[row]})
            self.assertEqual(calls,[])
            self.assertEqual(result['findings'][0]['severity'],want)

    def test_wrong_record_or_incomplete_read_retains_alert_and_fails_query(self):
        for case in ('id','withdrawn','provider','product','blob','unavailable'):
            row,record,gh,calls=self.psf_fixture()
            cna=record['containers']['cna']
            if case=='id':record['cveMetadata']['cveId']='CVE-2099-1111'
            if case=='withdrawn':record['cveMetadata']['state']='REJECTED'
            if case=='provider':cna['providerMetadata']['orgId']='untrusted'
            if case=='product':cna['affected'][0]['product']='other'
            def read(endpoint):
                result=gh(endpoint)
                if 'content' in result:
                    if case=='blob':result['sha']='0'*40
                    if case=='unavailable':raise OSError('offline')
                return result
            with self.subTest(case=case):
                result=m.scan_python(self.inventory(),read,lambda *_:{'vulns':[row]})
                self.assertEqual(result['status'],'failed')
                self.assertEqual(len(calls),1)
                self.assertEqual(len(result['findings']),2)
                self.assertTrue(all(f['severity']=='unknown' and not f['queryComplete'] for f in result['findings']))

    def test_ambiguous_or_inconsistent_psf_metric_never_supplies_lower_rating(self):
        for field,value in [('version','3.1'),('vectorString','CVSS:4.0/AV:L'),('baseScore',9.1),
                ('baseScore',True),('baseSeverity','low'),('multiple',None),('scenario',None)]:
            row,record,gh,_=self.psf_fixture()
            metrics=record['containers']['cna']['metrics']
            if field=='multiple':metrics.append(copy.deepcopy(metrics[0]))
            elif field=='scenario':metrics[0]['scenarios'][0]['value']='special'
            else:metrics[0]['cvssV4_0'][field]=value
            with self.subTest(field=field,value=value):
                result=m.scan_python(self.inventory(),gh,lambda *_:{'vulns':[row]})
                self.assertTrue(all(f['severity']=='unknown' for f in result['findings']))

    def test_general_v3_rating_requires_complete_identical_base_vector(self):
        row,record,gh,_=self.psf_fixture()
        metric=record['containers']['cna']['metrics'][0]
        data=metric['cvssV3_1']=metric.pop('cvssV4_0')
        data.update(version='3.1',baseScore=5.3,baseSeverity='MEDIUM')
        for vector,want in [('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N','moderate'),
                            ('CVSS:3.1/AV:N','unknown')]:
            data['vectorString']=vector
            row['severity']=[{'type':'CVSS_V3','score':vector}]
            self.assertEqual(m.python_rating(row,gh,{})[0],want)

    def test_python_wrong_repo_duplicate_or_incomplete_query_blocks(self):
        wrong=self.python_advisory();wrong['affected'][0]['ranges'][0]['repo']='https://github.com/other/repo'
        cases=[{'error':'query failure'},{'next_page_token':'more'},{'vulns':[wrong]},
               {'vulns':[self.python_advisory(),self.python_advisory()]},
               {'vulns':[{**self.python_advisory(),'withdrawn':'2099-01-01T00:00:00Z'}]}]
        for response in cases:
            with self.subTest(response=response),self.assertRaises(ValueError):
                m.scan_python(self.inventory(),lambda _: {'sha':'b'*40},lambda *a:response)

    def test_missing_or_non_cpython_identity_cannot_use_upstream_mapping(self):
        inventory=self.inventory();inventory['coverage'][1]['evidence'][1]['vendorVersion']='pypy'
        with self.assertRaises(ValueError):m.scan_python(inventory,lambda _:None,lambda *a:None)
        inventory=self.inventory();inventory['coverage'][0]['evidence']=[]
        with self.assertRaises(ValueError):m.scan_node(inventory,lambda _:None)


if __name__=='__main__':unittest.main()
