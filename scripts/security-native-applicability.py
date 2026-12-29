"""Reviewed prerequisites for native *application* findings. No text matching or issue writes."""
import hashlib
import io
import json
from pathlib import Path
import re
import zipfile

CONFIG = 'Config/Security/native-applicability.json'
LOCK = 'Config/Security/rdp-sources.json'
SCOPES = ('current-source', 'delivery-app')
HEX = re.compile('[0-9a-f]{64}')
FIELDS = ('id','scope','component','version','status','severity','url','fixedVersion','matchBasis','nativeRecord')


def require(ok, reason):
    if not ok:
        raise ValueError('Native evidence: '+reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    return sha(json.dumps(value,sort_keys=True,separators=(',',':')).encode())


def read(root, name):
    p=root/name
    require(p.is_file() and p.resolve()==p and p.is_relative_to(root), 'missing or redirected '+name)
    return p.read_bytes()


def inputs(root):
    """Bind the reviewed feature receipt to the exact build inputs and consumer graph."""
    files=json.loads(read(root,LOCK))['files']
    for name,h in files.items():
        require(sha(read(root,'Native/RDP/'+name))==h,'source drift')
    consumers={'Package.swift','Resources/Info.plist','scripts/build-app.sh',
               'scripts/swift-build-common.sh','scripts/prepare-release-build.sh','scripts/verify-app.sh',
               'scripts/security-app-licenses.py','Config/Security/app-licenses.json'}
    consumers.update(str(p.relative_to(root)) for p in (root/'Sources/MySSHClient').rglob('*.swift'))
    # Same canonical inputs as Native/RDP/package.py. Packaging code itself is
    # also pinned by sourceDigest, independently of the helper's input seal.
    return dict(sourceDigest=digest(files),
                desktopInputs=sha(json.dumps({k:v for k,v in files.items() if k!='package.py'},sort_keys=True).encode()),
                consumerDigest=digest({k:sha(read(root,k)) for k in sorted(consumers)}))


def configuration(root):
    root=root.resolve(strict=True)
    policy=json.loads(read(root,CONFIG))
    require(policy['schemaVersion']==1 and policy['grantsRiskException'] is False,'policy')
    require(policy['binding']==inputs(root),'reviewed build or consumer changed')
    build=policy['build']
    require(build['networkBlocked'] is True and len(build['outputs'])==9
            and all(HEX.fullmatch(h) for h in build['outputs'].values()),'build receipt')
    require(sha(json.dumps(build['inputs'],sort_keys=True).encode())==policy['binding']['desktopInputs'],
            'build inputs')
    features=build['features']
    require(features and all(v in ('ON','OFF') for v in features.values()),'feature values')
    manifest=json.loads(read(root,'Native/RDP/manifest.json'))
    components={c['name']:c for c in manifest['components'] if c['usage']!='build'}
    seen=set()
    for capability in policy['capabilities'].values():
        require(capability['kind'] in ('not-built','no-input') and capability['reason'].strip()
                and capability['components'] and set(capability['components'])<=components.keys(),
                'unreviewed capability')
        flags=capability['disabled']
        require(isinstance(flags,list) and set(flags)<=features.keys()
                and (flags or capability['kind']=='no-input'),'missing build condition')
        if capability['kind']=='no-input':
            require(capability['evidence'] and all(HEX.fullmatch(h) for h in capability['evidence'].values()),
                    'missing reviewed entry path')
            for name,h in capability['evidence'].items():
                require(sha(read(root,name))==h,'entry point changed')
    for r in policy['reviews']:
        key=(r['component'],r['id'])
        require(key not in seen and r['component'] in components
                and components[r['component']]['version']==r['version']
                and HEX.fullmatch(r['notice']) and r['requires']
                and all(r['component'] in policy['capabilities'][k]['components'] for k in r['requires']),
                'ambiguous or stale review')
        seen.add(key)
    return policy


def prerequisite(review, policy, record):
    """The listed conditions are necessary for *every* path in this reviewed notice."""
    if record['notice']!=review['notice'] or record['name']!=review['component']:
        return None
    for key in review['requires']:
        c=policy['capabilities'][key]
        if all(policy['build']['features'].get(flag)=='OFF' for flag in c['disabled']):
            return dict(kind=c['kind'],capability=key,reason=c['reason'])
    return None


def identity(f):
    return tuple(f[k] for k in ('component','id','scope'))


def project(f):
    return {k:f.get(k) for k in FIELDS}


def unpublished(f, source, manifest):
    """An authenticated reference carries no version or applicability conclusion."""
    ref, version = f['id'], f['version']
    proof = source.get('unpublished', {}).get(ref)
    if not proof:
        return False
    component, = [c for c in manifest['components'] if c['name'] == source['component']]
    pin = manifest['sources'][component['source']]
    refs = source['releaseReferences']
    return (f.get('evidenceStatus') == 'release-reference-without-public-advisory'
            and f['severity'] == 'unknown' and f.get('matchBasis') == 'unknown-range'
            and f.get('fixedVersion') is None and not f.get('impact')
            and f['url'] == f"https://github.com/{component['repository']}/releases/tag/{version}"
            and f['nativeRecord']['origin'] == 'native-rdp/'+component['name']
            and source['usage'] == component['usage'] and component['usage'] in ('bundled','static')
            and version == component['version'] == pin.get('tag') == proof['tag']
            and source['sha256'] == pin['sha256'] and source['repository'] == component['repository']
            and source['advisories'] > 0 and HEX.fullmatch(source['feedDigest'])
            and proof['feed'] == source['feedDigest'] and proof['lookup'] == [404,404]
            and proof['publishedAt'] and proof['commit'] == source['verifiedCommit'] == pin['commit']
            and HEX.fullmatch(proof['changeLog']) and HEX.fullmatch(proof['release'])
            and source['pendingReferences'].get(ref) == version
            and sum(group.count(ref) for group in refs.values()) == 1 and ref in refs[version]
            and ref not in source.get('observations', {})
            and digest(proof) == f['nativeRecord']['notice'])


def evaluate(report,root,policy):
    """Only exact, unambiguous rows from the original App collector are eligible."""
    coverage=report['rdpCoverage']
    rows=[c for c in report['collectionEvidence']['collectors'] if c['collector']=='app-source']
    require(len(rows)==1 and rows[0]['status']=='complete','missing application collector')
    raw=rows[0]['findings']
    rules={(x['component'],x['id']):x for x in policy['reviews']}
    matched=[]
    manifest = json.loads(read(root,'Native/RDP/manifest.json'))
    for f in report['findings']:
        if f.get('scope') not in SCOPES or not f.get('nativeRecord'):
            continue
        scope=f['scope']
        record=f['nativeRecord']
        rule=rules.get((record['name'],f['id']))
        reference = f.get('evidenceStatus') == 'release-reference-without-public-advisory'
        if not reference and (not rule or f['version']!=rule['version']):
            continue
        c=coverage[scope]
        sources=[item for item in c['components'] if item['component']==record['name']]
        require(len(sources)==1 and c['complete'] is True
                and c['sourceDigest']==policy['binding']['sourceDigest'],'scope or source drift')
        source=sources[0]
        if (source['version']!=f['version'] or source['repository']!=f['component']
                or source['usage']=='build' or source['sha256']!=record['archive']
                or f.get('status')!='needs-review' or f.get('queryComplete') is not True
                or f.get('acceptedRisk') or f.get('exceptionExpired')
                or f.get('impact',{}).get('status') not in (None,'needs-review')
                or f.get('dependencyPaths')!=[record['origin']]):
            continue
        original=[project(o) for o in raw if identity(o)==identity(f)]
        if original!=[project(f)]:
            continue
        if reference:
            if rule or not unpublished(f,source,manifest):
                continue
            decision=dict(kind='awaiting-publication',reason='同版已驗簽來源僅列公告連結，尚無公開內容。保留原始觀測並於例行掃描重新核對。')
        else:
            if (source.get('observations',{}).get(f['id'])!=record['notice']
                    or f.get('evidenceStatus') or f.get('severity') not in ('info','low','moderate','medium','high','critical')):
                continue
            decision=prerequisite(rule,policy,record)
        if decision:
            matched.append(dict(**decision, finding=digest(project(f)), scope=scope,
                                id=f['id'],component=f['component'],notice=record['notice']))
    # Disappearing/withdrawn advisories must be reviewed, not silently resolved.
    for scope in SCOPES:
        if scope not in coverage:
            continue
        observations={c['component']:c.get('observations',{}) for c in coverage[scope]['components']}
        for component,ref in rules:
            require(ref in observations.get(component,{}),'missing reviewed observation '+ref)
    return dict(policy=digest(policy),binding=policy['binding'],decisions=matched)


def record(report,root):
    data=evaluate(report,root,configuration(root))
    report['rdpCoverage']['current-source']['applicability']=data


def validate(report,root):
    current=report.get('rdpCoverage',{}).get('current-source',{})
    data=current.get('applicability')
    if data is None:
        require(not any(f.get('nativeRecord') for f in report.get('findings',[]))
                and not any(c.get('observations') for c in current.get('components',[])),
                'application evidence missing')
        return {}
    require(data==evaluate(report,root,configuration(root)),'changed applicability evidence')
    result={x['finding']:x for x in data['decisions']}
    require(len(result)==len(data['decisions']),'duplicate decision')
    return result


def decisions(report,root):
    if report.get('scanStatus')!='complete' or report.get('errors') or report.get('coverageErrors') or report.get('coverageGaps'):
        return {}
    return validate(report,root)


def attach(rows,report,root):
    verified=decisions(report,root)
    for row in rows:
        if row.get('issueAction')!='review' or row['releaseEffect']!='existing-policy':
            continue
        finding=report['findings'][row['findingIndex']]
        proof=verified.get(digest(project(finding)))
        if proof:
            pending = proof['kind']=='awaiting-publication'
            if pending and (report.get('vendorNotices',{}).get('checksComplete') is not True
                            or report.get('stalePreviousScan') or report.get('publicationMode')=='additive'
                            or report.get('priorIssueBindings',{}).get(row['key'])):
                continue
            row.update(nativeProof=proof,issueAction='candidate',
                       disposition='native-unpublished' if pending else 'native-reviewed',
                       releaseEffect='warn',priority='normal',reason=proof['reason'],
                       nextCheck='下次例行掃描查詢公告，公開後重新判定' if pending else '公告、來源、用途或建置條件變更時重新核對')


def filter_merge(report,findings,root):
    verified=decisions(report,root)
    bound={r['nativeProof']['finding'] for r in report['riskTriage']['rows'] if r.get('nativeProof')}
    proven=bound.intersection(verified)
    return [f for f in findings if digest(project(f)) not in proven]


def delivery(root,archive,expected,build):
    """Read only authenticated ZIP bytes. Never execute or extract a published artifact."""
    p=configuration(root)
    require(sha(archive)==expected,'signed ZIP changed')
    prefix='MyTerm.app/Contents/'
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        names=z.namelist()
        require(len(names)==len(set(names)),'duplicate delivery entries')
        def member(name,limit):
            info=z.getinfo(prefix+name)
            require(0<info.file_size<=limit and (info.external_attr>>16)&0o170000==0o100000,
                    'invalid delivery member')
            return z.read(info)
        seal=json.loads(member('Resources/Desktop.json',65536))
        require(seal['inputs']==p['binding']['desktopInputs'] and seal['features']==p['build']['features']
                and seal['build']==str(build),'signed desktop conditions differ')
        base='Helpers/MyTerm Desktop.app/Contents/'
        libs=seal['dependencies']
        require(len(libs)==5 and all(Path(k).name==k and k.endswith('.dylib') for k in libs),
                'unexpected desktop libraries')
        actual={n.removeprefix(prefix+base+'Frameworks/') for n in names
                if n.startswith(prefix+base+'Frameworks/') and not n.endswith('/')}
        require(actual==set(libs),'library set changed')
        for name,h in libs.items():
            require(sha(member(base+'Frameworks/'+name,128<<20))==h,'changed library')
        require(sha(member(base+'MacOS/Desktop',128<<20))==seal['sha256']
                and sha(member(base+'Resources/guest.sb',65536))==seal['profile']
                and seal['profile']==p['build']['inputs']['guest.sb'],'desktop seal')
    return dict(policy=digest(p),archive=expected,build=str(build),seal=digest(seal))


def release_rows(report,triage,ctx,root):
    verified=decisions(report,root)
    if not verified:
        return []
    if ctx['stage'] in ('publish','deploy'):
        proof=ctx.get('nativeDelivery',{})
        require(proof.get('policy')==digest(configuration(root)) and proof.get('build')==str(ctx['build'])
                and proof.get('archive')==ctx['assetHashes'][ctx['nativeArchive']]
                and 'delivery-app' in report['rdpCoverage'],'signed delivery evidence missing')
    result=[]
    for row in triage['rows']:
        if not row.get('nativeProof'):
            continue
        index=row['findingIndex']
        f=report['findings'][index]
        require(verified.get(digest(project(f)))==row['nativeProof'],'wrong release finding')
        result.append(dict(findingIndex=index,id=f['id'],scope=f['scope'],key=row['key'],
                           classification=('awaiting-native-publication' if row['nativeProof']['kind']=='awaiting-publication'
                                           else 'verified-native-prerequisite'),reason=row['reason'],
                           issueDisposition='aggregate-candidate',nativeProof=row['nativeProof']))
    return result
