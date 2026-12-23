#!/usr/bin/env python3
"""Read-only Node core and upstream CPython commit advisory queries.

Version mapping is not vendor backport or native-library coverage. Notices
without machine-readable advisories remain an independent required source.
"""
import base64
import datetime as dt
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
NODE_REPO = 'nodejs/security-wg'
PSF_ORG = '28c92f92-d60d-412d-b760-e73465c3df22'
CVE_REPO = 'CVEProject/cvelistV5'
CVSS = {'cvssV4_0': ('4.0', 'CVSS_V4'), 'cvssV3_1': ('3.1', 'CVSS_V3'),
        'cvssV3_0': ('3.0', 'CVSS_V3')}
BASE_VECTOR = {
    'CVSS_V3': r'AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]',
    'CVSS_V4': r'AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]/VC:[NLH]/VI:[NLH]/VA:[NLH]/SC:[NLH]/SI:[NLH]/SA:[NLH]',
}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def get_bytes(url):
    if not re.fullmatch(r'https://codeload\.github\.com/nodejs/security-wg/tar\.gz/[a-f0-9]{40}', url):
        raise ValueError('Unreviewed database archive URL')
    spec = importlib.util.spec_from_file_location('trust', ROOT/'scripts/python-toolchain.py')
    trust = importlib.util.module_from_spec(spec); spec.loader.exec_module(trust)
    with urllib.request.urlopen(url, context=trust.https_context(ROOT), timeout=30) as response:
        if response.url != url: raise ValueError('Database archive redirected')
        raw = response.read(32*1024*1024+1)
    if len(raw)>32*1024*1024: raise ValueError('Database archive exceeds limit')
    return raw


def node_records(gh, download=get_bytes):
    head = gh('repos/'+NODE_REPO+'/commits/main')
    if not isinstance(head,dict) or not re.fullmatch('[a-f0-9]{40}',head.get('sha','')):
        raise ValueError('Invalid database commit')
    commit=head['sha']
    listing = gh('repos/'+NODE_REPO+'/contents/vuln/core?ref='+commit)
    if not isinstance(listing,list) or not 1<len(listing)<1000:
        raise ValueError('Missing or possibly truncated core advisory listing')
    expected={}
    for item in listing:
        if item.get('name')=='index.json': continue  # May lag individual records.
        name=item.get('name','')
        if (item.get('type')!='file' or not re.fullmatch(r'[0-9]+\.json',name)
                or item.get('path')!='vuln/core/'+name or not re.fullmatch('[a-f0-9]{40}',item.get('sha',''))
                or type(item.get('size')) is not int or not 0<item['size']<=1024*1024 or name in expected):
            raise ValueError('Unknown or duplicate core advisory file')
        expected[name]=item
    if not expected: raise ValueError('Empty core advisory database')
    archive=download('https://codeload.github.com/'+NODE_REPO+'/tar.gz/'+commit)
    if len(archive)>32*1024*1024: raise ValueError('Oversized core database archive')
    result={};total=0;archive_total=0;prefix='security-wg-'+commit+'/vuln/core/'
    with tarfile.open(fileobj=io.BytesIO(archive),mode='r:gz') as tar:
        for count,member in enumerate(tar):
            if count>=20000: raise ValueError('Database archive entry limit exceeded')
            archive_total+=member.size
            if member.size<0 or archive_total>128*1024*1024:
                raise ValueError('Expanded database archive exceeds limit')
            if not member.name.startswith(prefix): continue
            name=member.name.removeprefix(prefix)
            if name=='index.json' or not name and member.isdir(): continue
            if name not in expected or name in result or not member.isfile() or member.size!=expected[name]['size']:
                raise ValueError('Database archive differs from official tree')
            total+=member.size
            if total>16*1024*1024: raise ValueError('Core records exceed limit')
            raw=tar.extractfile(member).read()
            if hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()!=expected[name]['sha']:
                raise ValueError('Core record differs from official Git blob')
            result[name]=json.loads(raw)
    if result.keys()!=expected.keys(): raise ValueError('Core database snapshot incomplete')
    return commit,result


def stable_version(value):
    if not isinstance(value,str) or not re.fullmatch(r'\d+\.\d+\.\d+',value):
        raise ValueError('Unmapped runtime version')
    return tuple(map(int,value.split('.')))


def stable_range(version, expression, *, require_complete=False):
    """Bounded stable-version subset of official npm ranges; unknown stays None."""
    current=stable_version(version)
    if not isinstance(expression,str) or len(expression)>512 or not expression.strip(): return None
    answers=[]
    pattern=r'(>=|<=|>|<|=|\^|~)?\s*(\*|[0-9]+(?:\.(?:[0-9]+|[xX*])){0,2})'
    for branch in expression.split('||'):
        tokens=re.findall(pattern,branch)
        if not tokens or re.sub(pattern,'',branch).strip(' ,'): answers.append(None);continue
        tests=[]
        for op,text in tokens:
            if text=='*': tests.append(True if not op else None);continue
            parts=text.split('.');known=[];wild=False
            for part in parts:
                if part in ('x','X','*'): wild=True
                elif wild: break
                else: known.append(int(part))
            if len(known)+sum(p in ('x','X','*') for p in parts)!=len(parts): tests.append(None);continue
            lower=tuple(known+[0]*(3-len(known)))
            end=list(lower);index=len(known)-1;end[index]+=1;end[index+1:]=[0]*(2-index);upper=tuple(end)
            partial=len(known)<3
            if op in ('^','~'):
                if wild: tests.append(None);continue
                index=(next((i for i,v in enumerate(known) if v),len(known)-1) if op=='^'
                       else 0 if len(known)==1 else 1)
                end=list(lower);end[index]+=1;end[index+1:]=[0]*(2-index)
                tests.append(lower<=current<tuple(end))
            elif op in ('','=',None): tests.append(lower<=current<upper if partial else current==lower)
            elif op=='>=': tests.append(current>=lower)
            elif op=='>': tests.append(current>=upper if partial else current>lower)
            elif op=='<=': tests.append(current<upper if partial else current<=lower)
            elif op=='<': tests.append(current<lower)
        if require_complete and None in tests:
            return None
        answers.append(False if False in tests else None if None in tests else all(tests))
    if require_complete and None in answers:
        return None
    return True if True in answers else None if None in answers else False


def runtime_origins(inventory, collector, component):
    rows=[r for r in inventory['coverage'] if r['id']==collector]
    if len(rows)!=1 or rows[0].get('status')!='inventoried': raise ValueError('Runtime inventory unavailable')
    evidence=rows[0]['evidence'];origins=[]
    for row in evidence:
        if row.get('component')==component:
            stable_version(row['vendorVersion'])
            role=row['role']
            if component=='python':
                impl=[e for e in evidence if e.get('role')==role and e.get('component')=='python-implementation']
                if len(impl)!=1 or impl[0].get('vendorVersion')!='cpython': raise ValueError('Not a verified CPython identity')
            origins.append({'origin':role+'/'+('cpython' if component=='python' else 'node'), 'version':row['vendorVersion']})
    required={'python-runtime/cpython','security-tools/cpython'} if component=='python' else {'node-runtime/node'}
    if len(origins)!=len(required) or {r['origin'] for r in origins}!=required: raise ValueError('Missing or duplicate runtime origins')
    return rows[0],origins


def normalize_severity(value):
    name = value.strip().lower() if isinstance(value, str) else ''
    if name == 'medium':
        return 'moderate'
    return name if name in ('critical', 'high', 'moderate', 'low') else 'unknown'


def github_json(repo, path, gh):
    asset = gh('repos/'+repo+'/contents/'+path)
    if (asset.get('type') != 'file' or asset.get('path') != path or asset.get('encoding') != 'base64'
            or not 0 < asset['size'] <= 1024*1024 or len(asset['content']) > 2*1024*1024):
        raise ValueError('Invalid advisory asset')
    raw = base64.b64decode(''.join(asset['content'].split()), validate=True)
    if (len(raw) != asset['size'] or
            hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest() != asset['sha']):
        raise ValueError('Advisory blob mismatch')
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def psf_record(identifier, path, gh, version=None, *, branch_proof=None):
    """Read only the fixed CVE List path derived from the observed ID."""
    record, sha = github_json(CVE_REPO, path, gh)
    meta = record['cveMetadata']
    cna = record['containers']['cna']
    provider = cna['providerMetadata']
    if (record.get('dataType') != 'CVE_RECORD' or not record['dataVersion'].startswith('5.')
            or meta.get('state') != 'PUBLISHED' or meta.get('cveId') != identifier
            or meta.get('assignerOrgId') != PSF_ORG or provider.get('orgId') != PSF_ORG
            or meta.get('assignerShortName') != 'PSF' or provider.get('shortName') != 'PSF'
            or not cna['affected'] or not all(p.get('vendor') == 'Python Software Foundation'
                and p.get('product') == 'CPython' for p in cna['affected'])):
        raise ValueError('Unverified PSF record')
    if version is not None:
        ranges = cna['affected'][0]['versions']
        if len(cna['affected']) != 1:
            raise ValueError('Ambiguous CPython product')
        if branch_proof is None:
            # Preserve the exact scope of legacy reviewed transfers.
            prior = [v for v in ranges if v['version']=='0' or v['version'].startswith('3.12.')]
            if version!='3.12.16' or prior!=[dict(version='0', lessThan='3.12.17', status='affected', versionType='python')]:
                raise ValueError('Unreviewed CPython affected range')
        else:
            current = stable_version(version)
            matches = []
            for row in ranges:
                upper = row.get('lessThan', '')
                if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', upper) or stable_version(upper)[:2]!=current[:2]:
                    continue
                if (row.get('versionType')!='python' or row.get('status')!='affected'
                        or set(row)-{'version','versionType','status','lessThan'}):
                    raise ValueError('Ambiguous CPython range')
                lower = (0,0,0) if row['version']=='0' else stable_version(row['version'])
                if lower<=current<stable_version(upper):
                    matches.append(upper)
            if len(matches)!=1:
                raise ValueError('No unique stable fix on the observed Python branch')
            branch_proof['fixedVersion']=matches[0]
    return cna.get('metrics', []), sha


def psf_rating(metrics, vectors):
    """Use the issuer's stated base score. Never infer one from a vector."""
    if not isinstance(metrics, list) or len(metrics) != 1 or not isinstance(metrics[0], dict):
        return None
    metric = metrics[0]
    keys = [k for k in metric if k.startswith('cvss')]
    if (len(keys) != 1 or keys[0] not in CVSS or not isinstance(metric[keys[0]], dict)
            or metric.get('format', 'CVSS') != 'CVSS'
            or metric.get('scenarios') != [{'lang':'en', 'value':'GENERAL'}]):
        return None
    version, kind = CVSS[keys[0]]
    data = metric[keys[0]]
    score, vector = data.get('baseScore'), data.get('vectorString')
    prefix = 'CVSS:'+version+'/'
    if (data.get('version') != version or not isinstance(vector, str)
            or not vector.startswith(prefix) or not re.fullmatch(BASE_VECTOR[kind], vector[len(prefix):])
            or vectors != [{'type':kind, 'score':vector}]
            or type(score) not in (int, float) or not 0 <= score <= 10 or round(score, 1) != score):
        return None
    if score == 0:
        if str(data.get('baseSeverity')).strip().upper() != 'NONE':
            return None
        return {k:data[k] for k in ('version','vectorString','baseScore','baseSeverity')}
    level = 'low' if score < 4 else 'moderate' if score < 7 else 'high' if score < 9 else 'critical'
    if normalize_severity(data.get('baseSeverity')) != level:
        return None
    return {k:data[k] for k in ('version','vectorString','baseScore','baseSeverity')}


def reviewed_alias(row, rule, version, gh, query):
    ident = row['id']
    cve = rule['cve'] if rule else next(a for a in row['aliases'] if a.startswith('CVE-'))
    match = re.fullmatch(r'CVE-([0-9]{4})-([0-9]{4,19})', cve)
    if (not match or not re.fullmatch(r'PSF-[0-9]{4}-[0-9]+', ident)
            or [a for a in row['aliases'] if a.startswith('CVE-')] != [cve]):
        raise ValueError('Ambiguous PSF alias')
    path = 'advisories/python/'+ident+'.json'
    psf, raw_sha = github_json('psf/advisory-database', path, gh)
    affected, = row['affected']
    published = dt.datetime.fromisoformat(psf['published'])
    if (psf['id'] != ident or psf['aliases'] != [cve] or psf.get('withdrawn') or row.get('withdrawn')
            or not published.tzinfo or published > dt.datetime.now(dt.timezone.utc)
            or psf['published'] != row['published'] or psf['details'] != row['details']
            or psf['affected'] != [{'ranges':affected['ranges']}]
            or 'v'+version not in affected['versions']
            or affected['database_specific']['source'] != 'https://github.com/psf/advisory-database/blob/main/'+path
            or (rule and digest({k:psf[k] for k in ('id','published','aliases','details','affected')}) != rule['psfSHA256'])):
        raise ValueError('PSF origin or scope changed')
    alias = query('https://api.osv.dev/v1/vulns/'+cve, None)
    db = alias['database_specific']
    path = f'cves/{match[1]}/{match[2][:-3]}xxx/{cve}.json'
    source = 'https://github.com/'+CVE_REPO+'/tree/main/'+path
    if (alias['id'] != cve or alias.get('withdrawn') or alias['published'] != psf['published']
            or [a for a in alias['aliases'] if a.startswith(('PSF-', 'CVE-'))] != [ident]
            or db.get('cna_assigner') != 'PSF' or db.get('osv_generated_from') != source
            or len(alias['affected']) != 1 or len(alias['affected'][0]['ranges']) != 1
            or alias['affected'][0]['ranges'][0].get('type') != 'GIT'
            or alias['affected'][0]['ranges'][0].get('repo') != 'https://github.com/python/cpython'):
        raise ValueError('CVE alias or source changed')
    branch = {} if rule is None else None
    metrics, sha = psf_record(cve, path, gh, version, branch_proof=branch)
    rating = psf_rating(metrics, alias['severity'])
    if not rating:
        raise ValueError('Unverified PSF rating')
    level = normalize_severity(rating['baseSeverity'])
    for record in (psf, row, alias):
        stated = record.get('database_specific', {}).get('severity')
        if ((stated is not None and (str(stated).strip().upper()!='NONE' if rating['baseScore']==0
                                    else normalize_severity(stated) != level))
                or record.get('severity', alias['severity']) != alias['severity']):
            raise ValueError('Conflicting PSF severity')
    return dict(cve=cve, version=version,
                psfSHA256=digest({k:psf[k] for k in ('id','published','aliases','details','affected')}),
                psfBlobSHA256=raw_sha, aliasSHA256=digest(alias), cnaSource=source,
                cnaSHA256=sha, rating=rating, **(branch or {}))


def python_rating(row, gh, cache, *, rule=None, version=None, query=None):
    db = row.get('database_specific', {})
    level = db.get('severity')
    evidence = {'source':'OSV', 'rawSeverity':level, 'advisorySHA256':digest(row)}
    severity = normalize_severity(level)
    # Resolve new PSF identities for notification only. A rating does not
    # grant the release treatment of an explicitly reviewed transfer.
    discover = (rule is None and re.fullmatch(r'PSF-[0-9]{4}-[0-9]+', row['id'])
                and isinstance(row.get('aliases'),list)
                and len([a for a in row['aliases'] if isinstance(a,str) and a.startswith('CVE-')])==1)
    if rule is not None or discover:
        key = (evidence['advisorySHA256'], version)
        if key not in cache:
            try:
                cache[key] = reviewed_alias(row, rule, version, gh, query)
            except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.TimeoutExpired):
                cache[key] = None
        if cache[key] is None:
            return severity, dict(evidence, lookupFailed=True)
        evidence.update(cache[key])
        if discover:
            evidence['notificationOnly']=True
        if evidence['rating']['baseScore']==0:
            return 'info', evidence
        return normalize_severity(evidence['rating']['baseSeverity']), evidence
    match = re.fullmatch(r'CVE-([0-9]{4})-([0-9]{4,19})', row['id'])
    missing = level is None or (isinstance(level, str) and level.strip().lower() in ('', 'unknown'))
    if not missing or not match or db.get('cna_assigner') != 'PSF':
        return severity, evidence
    path = f"cves/{match[1]}/{match[2][:-3]}xxx/{row['id']}.json"
    source = 'https://github.com/'+CVE_REPO+'/tree/main/'+path
    if db.get('osv_generated_from') != source:
        return 'unknown', evidence
    # Cache the immutable input for the scan, not its decision for a different OSV row.
    if path not in cache:
        try:
            cache[path] = psf_record(row['id'], path, gh)
        except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.TimeoutExpired):
            cache[path] = None
    if cache[path] is None:
        return 'unknown', dict(evidence, lookupFailed=True)
    metrics, sha = cache[path]
    rating = psf_rating(metrics, row.get('severity'))
    evidence.update(cnaSource=source, cnaSHA256=sha, rating=rating)
    if rating and rating['baseScore']==0:
        evidence['notificationOnly']=True
        return 'info', evidence
    return (normalize_severity(rating['baseSeverity']) if rating else 'unknown'), evidence


def finding(identifier, component, origin, inventory, url, severity, *, basis, fixed=''):
    return {'id':identifier,'component':component,'version':origin['version'],'scope':'development',
            'severity':'info' if severity=='info' and component=='CPython' else normalize_severity(severity),
            'matchBasis':basis,
            'status':'needs-review','queryComplete':True,'url':url,'fixedVersion':fixed,
            'dependencyPaths':[origin['origin']], 'environmentObservations':[{
                'environment':inventory['environment'],'origin':origin['origin'],'versions':[origin['version']]}]}


def scan_node(inventory,gh,download=get_bytes):
    item,origins=runtime_origins(inventory,'node','node');commit,records=node_records(gh,download)
    findings=[];evidence=[]
    for name,row in records.items():
        if not isinstance(row,dict) or not isinstance(row.get('vulnerable'),str) or not isinstance(row.get('patched'),str):
            raise ValueError('Malformed Node core advisory')
        ids=row.get('cve',[])
        if not isinstance(ids,list) or any(not re.fullmatch(r'CVE-\d{4}-\d{4,}',v) for v in ids):
            raise ValueError('Invalid Node advisory identity')
        for origin in origins:
            vulnerable=stable_range(origin['version'],row['vulnerable']);patched=stable_range(origin['version'],row['patched'])
            if vulnerable is False or patched is True: continue
            # An unsupported alternative cannot be evidence for a lower priority.
            certain = (stable_range(origin['version'],row['vulnerable'],require_complete=True) is True
                       and stable_range(origin['version'],row['patched'],require_complete=True) is False)
            for identifier in ids or ['NODE-CORE-'+name.removesuffix('.json')]:
                basis='version-only' if certain else 'unresolved-version'
                url='https://github.com/'+NODE_REPO+'/blob/'+commit+'/vuln/core/'+name
                findings.append(finding(identifier,'Node.js',origin,inventory,url,row.get('severity'),
                                        basis=basis,fixed=row['patched']))
                evidence.append({'id':identifier,'origin':origin['origin'],'source':url,
                    'rawSeverity':row.get('severity'),'advisorySHA256':digest(row),
                    'severity':findings[-1]['severity']})
    return {'status':'complete','source':'Node core advisories','collector':'node','coverageDigest':digest(item),
            'checkedAt':dt.datetime.now(dt.timezone.utc).isoformat(),'upstreamCommit':commit,'queriedRecords':len(records),
            'sources':origins,'findings':findings,'severityEvidence':evidence,'vendorBackportsCovered':False}


def scan_python(inventory,gh,query):
    aliases=json.loads((ROOT/'Config/Security/risk-triage.json').read_bytes())['cpythonAliases']
    item,origins=runtime_origins(inventory,'python','python');cache={};findings=[];mapping=[]
    cna_cache={};evidence=[]
    for origin in origins:
        version=origin['version']
        if version not in cache:
            commit=gh('repos/python/cpython/commits/v'+version)['sha']
            if not re.fullmatch('[a-f0-9]{40}',commit): raise ValueError('Invalid upstream CPython commit')
            response=query('https://api.osv.dev/v1/query',{'commit':commit})
            if (not isinstance(response,dict) or set(response)-{'vulns','next_page_token'} or response.get('next_page_token') or
                    not isinstance(response.get('vulns',[]),list) or len(response.get('vulns',[]))>1000):
                raise ValueError('Incomplete CPython commit query')
            cache[version]=(commit,response.get('vulns',[]))
        commit,records=cache[version];mapping.append({**origin,'upstreamCommit':commit})
        seen=set()
        for row in records:
            identifier=row.get('id','')
            if not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}',identifier) or identifier in seen:
                raise ValueError('Invalid or duplicate CPython advisory')
            seen.add(identifier)
            if row.get('withdrawn') and identifier not in aliases:
                stamp=dt.datetime.fromisoformat(row['withdrawn'])
                if stamp.tzinfo is None or stamp>dt.datetime.now(dt.timezone.utc): raise ValueError('Invalid withdrawal')
                continue
            if not any(r.get('type')=='GIT' and r.get('repo')=='https://github.com/python/cpython'
                       for a in row.get('affected',[]) for r in a.get('ranges',[])):
                raise ValueError('Commit finding does not identify CPython')
            severity, proof=python_rating(row,gh,cna_cache,rule=aliases.get(identifier),version=version,query=query)
            evidence.append(dict(proof,id=identifier,origin=origin['origin'],severity=severity))
            result=finding(identifier,'CPython',origin,inventory,'https://osv.dev/vulnerability/'+identifier,
                           severity,basis='version-only',fixed=proof.get('fixedVersion',''))
            if proof.get('lookupFailed'):
                result['queryComplete']=False
            findings.append(result)
    return {'status':'failed' if any(e.get('lookupFailed') for e in evidence) else 'complete',
            'severityEvidence':evidence,'source':'CPython commit advisories','collector':'python','coverageDigest':digest(item),
            'checkedAt':dt.datetime.now(dt.timezone.utc).isoformat(),'sources':mapping,'findings':findings,
            'mappingMeaning':'Observed CPython version mapped to official upstream release commit; downstream patches and native libraries remain separate',
            'vendorBackportsCovered':False}
