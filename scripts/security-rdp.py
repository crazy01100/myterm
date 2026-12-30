"""Native RDP source, artifact dependency and advisory evidence. Read-only providers."""
import base64
import datetime as dt
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
POLICY = 'Config/Security/rdp-sources.json'
MANIFEST = 'Native/RDP/manifest.json'
RUNTIME = {'FreeRDP', 'WinPR', 'OpenSSL', 'SDL3', 'SDL3_ttf', 'FreeType', 'Open Sans'}
TOOLS = {'CMake'}
HEX = re.compile('[0-9a-f]{64}')
QUERY = 'Native RDP sources and advisories'
CURRENT_PATCH_COUNT = 32


def require(condition, reason):
    if not condition:
        raise ValueError('Native RDP: ' + reason)


def digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def checked(path):
    require(path.resolve() == path and path.is_file(), 'missing or redirected input')
    return path.read_bytes()


def source(root=ROOT):
    manifest, fingerprint, count = _checked_source(root)
    require(count == CURRENT_PATCH_COUNT, 'patch inventory')
    return manifest, fingerprint


def _unique_fields(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), 'duplicate inventory field')
    return fields


def _checked_source(root):
    """Check a complete source snapshot before deriving its patch count."""
    root = root.resolve(strict=True)
    directory = root/'Native/RDP'
    policy = json.loads(checked(root/POLICY), object_pairs_hook=_unique_fields)
    paths = [p for p in directory.rglob('*') if '__pycache__' not in p.parts]
    require(not any(p.is_symlink() for p in paths), 'redirected source')
    hashes = {str(f.relative_to(directory)): hashlib.sha256(checked(f)).hexdigest()
              for f in paths if f.is_file()}
    require(policy['files'] == hashes, 'source inventory changed')
    manifest = json.loads(checked(root/MANIFEST))
    patches = json.loads(checked(directory/'patches.json'), object_pairs_hook=_unique_fields)
    require(manifest['schema'] == 1 and manifest['arch']=='arm64' and manifest['minimum']=='27.0', 'platform')
    files = {path for path in hashes if path.startswith('patches/')}
    require(isinstance(patches, dict) and 0 < len(patches) == len(files) and
            {v['file'] for v in patches.values()} == files, 'patch inventory')
    for key, row in patches.items():
        require(key.startswith('client/SDL/SDL3/') and '..' not in Path(key).parts and
                row['patchSHA256']==hashes[row['file']] and HEX.fullmatch(row['sha256']) and
                row['verify'] and row['reason'] and row['retire'], 'unreviewed patch')
    require(set(manifest['tools']) == {'Apple Clang','macOS SDK','codesign'}, 'tool inventory')
    require({c['name'] for c in manifest['components']} == RUNTIME | TOOLS and
            len(manifest['components']) == len(RUNTIME | TOOLS), 'missing component')
    for c in manifest['components']:
        src = manifest['sources'][c['source']]
        require(HEX.fullmatch(src['sha256']) and src['url'].startswith('https://') and
                src['url'].endswith('/'+src['archive']) and c['version'] in src['archive'] and
                c['license'] and re.fullmatch(r'[\w.-]+/[\w.-]+',c['repository']), 'unmapped component')
    return manifest, digest(hashes), len(files)


def inventory(manifest, tools=False):
    items = []
    for c in manifest['components']:
        if (c['usage']=='build') != tools:
            continue
        src = manifest['sources'][c['source']]
        row = dict(ecosystem='native', name='https://github.com/'+c['repository'], version=c['version'],
                   rdpComponent=c['name'], linkage=c['usage'], archiveSHA256=src['sha256'])
        if 'commit' in src and 'tag' in src:
            row.update(revision=src['commit'], tag=src['tag'])
        if c['usage']=='font':
            row['resourceSHA256']=manifest['fontSHA256']
        items.append(row)
    return items


def repository_advisories(repo):
    # GitHub uses Link cursors for repository advisories. Page numbers can
    # repeat the same first hundred entries indefinitely.
    result=subprocess.run([str(ROOT/'scripts/project-gh.sh'),'api','--method','GET','--paginate','--slurp',
        f'repos/{repo}/security-advisories?per_page=100&state=published'], capture_output=True,timeout=120)
    require(result.returncode==0 and len(result.stdout)<=32*1024*1024,'repository query failed '+repo)
    pages=json.loads(result.stdout)
    require(isinstance(pages,list) and 0<len(pages)<=20 and
            all(isinstance(page,list) and len(page)<=100 for page in pages),'invalid cursor response')
    return [row for page in pages for row in page]


def compare_fix(gh, repo, rev, patch, cache):
    # Only exact upstream tags with proven ancestry can resolve ambiguous ranges.
    if not rev or not patch:
        return False
    for tag in map(str.strip,patch.split(',')):
        if not re.fullmatch(r'\d+\.\d+\.\d+(?:-[a-z0-9.]+)?',tag):
            continue
        k = (repo,rev,tag)
        if k not in cache:
            try:
                value = gh(f'repos/{repo}/compare/{tag}...{rev}?per_page=1')
                cache[k] = value.get('status') in ('identical','ahead') and value.get('behind_by') == 0
            except ValueError:
                cache[k] = False
        if cache[k]:
            return True
    return False


def release_references(releases, version, notices):
    """Keep upstream notices visible during the gap before public GHSA publication."""
    def parts(tag):
        return tuple(map(int, tag.split('.')))
    rows = {}
    for release in releases:
        tag = release['tag_name']
        if release['draft'] or release['prerelease'] or not re.fullmatch(r'\d+\.\d+\.\d+',tag):
            continue
        if parts(tag) < parts(version):
            continue
        body = release.get('body')
        require(isinstance(body,str) and tag not in rows, 'incomplete release notes')
        rows[tag] = sorted(set(re.findall(r'\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b',body)))
    require(version in rows,'release list does not reach pinned FreeRDP version')
    known = {n['ghsa_id'] for n in notices}
    missing = {ref:tag for tag in sorted(rows,key=parts) for ref in rows[tag] if ref not in known}
    return rows, missing


def advisory_status(path, identifier):
    """Only the public lookup can establish absence. Never log its body, headers or stderr."""
    scope = 'repository' if path.startswith('repos/') else 'global'
    if not path.endswith('/'+identifier):
        raise ValueError(f'{scope} advisory identity mismatch')
    try:
        result = subprocess.run([str(ROOT/'scripts/project-gh.sh'), 'public-advisory-status', path],
                                capture_output=True, timeout=45)
    except subprocess.TimeoutExpired:
        raise ValueError(f'{scope} advisory timeout') from None
    try:
        payload = json.loads(result.stdout)
        if not isinstance(payload,dict) or set(payload) != {'status','result'}:
            raise ValueError
        status, reason = payload['status'], payload['result']
        if type(status) is not int or not 0 <= status <= 599 or not isinstance(reason,str):
            raise ValueError
    except (ValueError,RecursionError):
        raise ValueError(f'{scope} advisory invalid response') from None
    if result.returncode == 0 and (status,reason) in ((404,'not-found'),(200,'published')):
        return status
    if reason not in ('http','headers','length','timeout','payload','transport',
                      'quota-exhausted','secondary-rate-limit','rate-limit','access-denied','retry-after'):
        reason = 'invalid'
    raise ValueError(f'{scope} advisory HTTP {status} ({reason})')


def references_only(text, repo, ids):
    """Recognize a bare list, never a notice describing affected functionality."""
    parts = re.split(r'(?m)^##\s+', text.replace('\r\n','\n'))
    blocks = [s.splitlines()[1:] for s in parts[1:]
              if s.split('\n',1)[0].strip().casefold() in ('cve','security advisories')]
    if len(blocks) != 1 or not ids:
        return False
    lines = [s.strip() for s in blocks[0] if s.strip()]
    expected = [f'https://github.com/{repo}/security/advisories/{ref}' for ref in ids]
    return (all(s.startswith(('* ', '- ')) for s in lines)
            and sorted(s[2:] for s in lines) == sorted(expected)
            and all(text.count(ref) == 1 for ref in ids))


def publication_evidence(gh, cache, releases, receipt):
    """Only the pinned, signed release can supply reference-only evidence."""
    repo, version = receipt['repository'], receipt['version']
    refs = receipt['releaseReferences']
    selected = [ref for ref, tag in receipt['pendingReferences'].items()
                if tag == version and sum(ref in group for group in refs.values()) == 1]
    if not selected:
        return {}
    release = next(r for r in releases if r['tag_name'] == version and not r['prerelease'] and not r['draft'])
    if (release.get('immutable') is not True or not release.get('published_at')
            or not references_only(release['body'], repo, refs[version])):
        return {}
    revision = receipt['verifiedCommit']
    key = ('signed-changes', repo, revision)
    if key not in cache:
        response = gh(f'repos/{repo}/contents/ChangeLog?ref={revision}')
        require(response['encoding'] == 'base64' and response['type'] == 'file', 'invalid change log')
        content = base64.b64decode(''.join(response['content'].split()), validate=True)
        require(len(content) == response['size'] and 0 < len(content) <= 1024*1024, 'truncated change log')
        cache[key] = content.decode().split('\n# ', 1)[0]
    entry = cache[key]
    if (not entry.split('\n',1)[0].strip().endswith(' Version '+version)
            or not references_only(entry, repo, refs[version])):
        return {}
    records = {}
    for ref in selected:
        lookup = ('advisory-publication', repo, ref)
        if lookup not in cache:
            cache[lookup] = [advisory_status(path, ref) for path in
                             (f'repos/{repo}/security-advisories/{ref}', f'advisories/{ref}')]
        # A public record missing from the repository feed is a coverage conflict.
        for scope, status in zip(('repository', 'global'), cache[lookup], strict=True):
            require(status == 404, scope+' advisory published but missing from feed '+ref)
        records[ref] = dict(release=digest(release['body']), changeLog=digest(entry),
                            publishedAt=release['published_at'], lookup=cache[lookup],
                            tag=version, commit=revision, feed=receipt['feedDigest'])
    return records


def scan(items, scope, report, cache, gh, advisories, affected, native):
    """Each scope uses its own signed or source-pinned versions, never system libraries."""
    manifest, source_id = source()
    rows=[item for item in items if 'rdpComponent' in item]
    if not rows:
        require(scope!='current-source','missing native inventory')
        return
    require(len(rows)==len(RUNTIME) and {r['rdpComponent'] for r in rows}==RUNTIME,'partial delivery')
    if scope=='current-source' or scope=='delivery-app':
        require(sorted(rows,key=digest)==sorted(inventory(manifest),key=digest),'runtime drift')
    if scope=='current-source':
        rows += inventory(manifest,tools=True)
    proofs=[]
    seen=set()
    for row in rows:
        name=row['rdpComponent']
        repo=row['name'].removeprefix('https://github.com/')
        version=row['version']
        require(repo==next(c['repository'] for c in manifest['components'] if c['name']==name)
                and HEX.fullmatch(row['archiveSHA256']) and re.fullmatch(r'\d+\.\d+\.\d+',version),'repository identity')
        if repo not in cache:
            cache[repo]=advisories(repo)
        notices=cache[repo]
        require(isinstance(notices,list) and len({n['ghsa_id'] for n in notices})==len(notices),
                'invalid or repeated advisory page')
        receipt=dict(component=name,version=version,repository=repo,usage=row['linkage'],
                     sha256=row['archiveSHA256'],advisories=len(notices),feedDigest=digest(notices))
        proofs.append(receipt)
        releases_key=('release-list',repo)
        if releases_key not in cache:
            cache[releases_key]=gh(f'repos/{repo}/releases?per_page=100')
        releases=cache[releases_key]
        if repo not in report['upstreamReleases']:
            require(isinstance(releases,list),'release metadata')
            stable=[r for r in releases if not r['draft'] and not r['prerelease'] and
                    (name!='OpenSSL' or r['tag_name'].startswith('openssl-3.5.'))]
            if stable:
                current={'tag':stable[0]['tag_name'],'publishedAt':stable[0]['published_at']}
            else:
                tags=gh(f'repos/{repo}/tags?per_page=1')
                require(isinstance(tags,list),'tag query')
                current={'tag':tags[0]['name'] if tags else None,'publishedAt':None}
            report['upstreamReleases'][repo]=current
        if row.get('tag') and (repo,version) not in seen and row['linkage'] != 'font':
            require(notices,'empty upstream advisory history')
            require(row['tag']==version and re.fullmatch('[0-9a-f]{40}',row['revision']),'tag input')
            ref=gh(f'repos/{repo}/git/ref/tags/{version}')['object']
            require(ref['type']=='tag' and re.fullmatch('[0-9a-f]{40}',ref['sha']),'annotated tag')
            signed=gh(f'repos/{repo}/git/tags/'+ref['sha'])
            require(signed['tag']==version and signed['verification']['verified'] is True and
                    signed['object']['sha']==row['revision'],'tag moved or not verified')
            receipt['verifiedCommit']=row['revision']
            refs, pending = release_references(releases,version,notices)
            receipt.update(releaseReferences=refs, pendingReferences=pending)
            proof = publication_evidence(gh,cache,releases,receipt) if scope != "released-app" else {}
            receipt['unpublished'] = proof
            for identifier, tag in sorted(pending.items()):
                evidence = {}
                if identifier in proof:
                    evidence['nativeRecord'] = dict(name=name, archive=row['archiveSHA256'],
                        notice=digest(proof[identifier]), origin='native-rdp/'+name)
                report['findings'].append(dict(id=identifier, component=repo, version=version, scope=scope,
                    status='needs-review', matchBasis='unknown-range', severity='unknown', fixedVersion=None,
                    url=f'https://github.com/{repo}/releases/tag/{tag}', dependencyPaths=['native-rdp/'+name],
                    evidenceStatus='release-reference-without-public-advisory', **evidence))
        if name=='FreeRDP':
            branch = 'GHSA-mv25-f4p2-5mxx'
            recorded = [n for n in notices if n['ghsa_id']==branch]
            require(len(recorded)==1, 'missing tracked FreeRDP branch advisory')
            receipt['branchReview']=[branch]
            receipt['branchWithdrawn']=bool(recorded[0].get('withdrawn_at'))
            receipt['branchDigest']=digest(recorded[0])
            # Record the independent branch discrepancy even if the upstream
            # numeric range excludes this version. Never mark it fixed here.
            recipe=checked(ROOT/'Native/RDP/recipe/desktop.sh')
            require(b'-DWITH_KRB5=OFF' in recipe and b'-DWITH_KRB5=ON' not in recipe,'Kerberos selection changed')
            receipt['kerberosEnabled']=False
        if name=='OpenSSL':
            environment=report.get('observedEnvironment')
            require(environment in ('local','ci','deployment'),'missing or unknown execution environment')
            key=('rdp-openssl',environment,version)
            if key not in cache:
                cache[key]=native.scan_openssl({'environment':environment,'coverage':[{'id':'app','evidence':[
                    {'component':'openssl','vendorVersion':version,'role':'native-rdp'}]}]})
            result=cache[key]
            receipt['officialCNA']=result['queriedAdvisories']
            require(receipt['officialCNA']>0,'missing OpenSSL coverage')
            for finding in result['findings']:
                require(finding.get('version')==version and finding.get('dependencyPaths')==['native-rdp/openssl']
                        and finding.get('environmentObservations')==[
                            dict(environment=environment,origin='native-rdp/openssl',versions=[version])],
                        'OpenSSL observation does not match native inventory')
                evidence=dict(finding)
                notice=evidence.pop('nativeNotice')
                receipt.setdefault('observations',{})[finding['id']]=notice
                record=dict(name=name,archive=row['archiveSHA256'],notice=notice,origin='native-rdp/openssl')
                report['findings'].append(dict(evidence,component=repo,scope=scope,nativeRecord=record))
        if name=='OpenSSL':
            receipt['supportEnd']='2030-04-08'
            receipt['reviewDue']=(dt.date(2030,4,8)-dt.datetime.now(dt.timezone.utc).date()).days<=180
        # WinPR ships in the same FreeRDP tree. Keep both identities, one finding per upstream.
        if (repo,version) in seen:
            continue
        seen.add((repo,version))
        for notice in notices:
            if notice.get('withdrawn_at'):
                continue
            require(re.fullmatch('GHSA-[a-z0-9-]{14}',notice['ghsa_id']) and
                    notice['html_url'].startswith('https://github.com/'+repo+'/security/advisories/'),
                    'unexpected advisory identity')
            for vuln in notice.get('vulnerabilities') or [{}]:
                bounds=vuln.get('vulnerable_version_range','')
                match=None if name=='Open Sans' else affected(version,bounds)
                # A major-only wildcard on a separate package row is not a
                # claim about every newer major. Keep other unknown syntax open.
                major = re.fullmatch(r'(\d+)\.[xX*]',bounds or '')
                if major and name!='Open Sans':
                    match = major[1] == version.split('.')[0]
                if match is False:
                    continue
                fixed=vuln.get('patched_versions')
                if name=='FreeRDP' and compare_fix(gh,repo,row['revision'],fixed,cache):
                    receipt.setdefault('ancestorFixes',[]).append([notice['ghsa_id'],fixed])
                    continue
                value=digest({k:notice.get(k) for k in ('ghsa_id','cve_id','html_url','withdrawn_at',
                    'summary','description','vulnerabilities','severity','cvss','cwes','updated_at')})
                receipt.setdefault('observations',{})[notice['ghsa_id']]=value
                record=dict(name=name,archive=row['archiveSHA256'],notice=value,origin='native-rdp/'+name)
                report['findings'].append(dict(id=notice['ghsa_id'],component=repo,version=version,nativeRecord=record,
                    scope='development' if name=='CMake' else scope, severity=notice.get('severity') or 'unknown',
                    status='needs-review',matchBasis='version-only' if match else 'unknown-range',
                    url=notice['html_url'],fixedVersion=fixed,dependencyPaths=['native-rdp/'+name]))
    require(source()[1]==source_id,'inputs changed during advisory collection')
    report.setdefault('rdpCoverage',{})[scope]=dict(complete=True,sourceDigest=source_id,
        checkedAt=dt.datetime.now(dt.timezone.utc).isoformat(),components=proofs,
        inventoryDigest=digest(sorted(rows,key=digest)),patches=CURRENT_PATCH_COUNT,tools=manifest['tools'],
        limits='Repository advisories and official OpenSSL CNA. A mirror, font snapshot or empty feed is limited evidence.')


def validate(report,root=ROOT):
    manifest, fingerprint=source(root)
    return _validate_coverage(report, root, manifest, fingerprint, CURRENT_PATCH_COUNT)


def validate_historical(report, root):
    """Only for the data snapshot of a verified ancestor built by monitor restore."""
    return _validate_coverage(report, root, *_checked_source(root))


def _validate_coverage(report, root, manifest, fingerprint, patch_count):
    coverage=report.get('rdpCoverage',{})
    require('current-source' in coverage, 'coverage absent')
    tag = report.get('releaseTag')
    if tag and re.match(r'^v?\d+\.',tag) and int(tag.lstrip('v').split('.')[0])>=2:
        require('released-app' in coverage,'released app coverage absent')
    for scope, row in coverage.items():
        components=row['components']
        ids={c['component'] for c in components}
        expected=RUNTIME | (TOOLS if scope=='current-source' else set())
        require(scope in ('current-source','released-app','delivery-app') and row['complete'] is True and
                ids==expected and len(components)==len(ids) and row['sourceDigest']==fingerprint and
                type(row.get('patches')) is int and row['patches']==patch_count and
                row['tools']==manifest['tools'], 'incomplete coverage')
        stamp=dt.datetime.fromisoformat(row['checkedAt'])
        start=dt.datetime.fromisoformat(report['checkedAt'])
        require(stamp.tzinfo and start.tzinfo and 0 <= (stamp-start).total_seconds() < 3600,'stale collection')
        for item in components:
            require(HEX.fullmatch(item['feedDigest']) and item['advisories']>=0,'invalid advisory evidence')
            if item['component']=='FreeRDP':
                require(item['advisories']>0 and re.fullmatch('[0-9a-f]{40}',item.get('verifiedCommit',''))
                        and item.get('branchReview')==['GHSA-mv25-f4p2-5mxx']
                        and HEX.fullmatch(item.get('branchDigest',''))
                        and item.get('kerberosEnabled') is False,'missing signed FreeRDP evidence')
            if item['component']=='FreeRDP' or 'verifiedCommit' in item or 'unpublished' in item:
                references=item['releaseReferences']
                pending=item['pendingReferences']
                require(item['version'] in references and isinstance(pending,dict)
                        and set(item['unpublished']) <= pending.keys(),'missing release evidence')
                for ref,tag in pending.items():
                    matches=[f for f in report['findings'] if f['id']==ref and
                             f['component']==item['repository'] and f['scope']==scope]
                    require(ref in references.get(tag,[]) and len(matches)==1 and
                            matches[0]['status']=='needs-review' and matches[0]['version']==item['version']
                            and matches[0].get('evidenceStatus')=='release-reference-without-public-advisory',
                            'untracked upstream release reference')
                    if ref in item['unpublished']:
                        require(matches[0].get('nativeRecord',{}).get('notice')==digest(item['unpublished'][ref]),
                                'publication evidence changed')
            if item['component']=='OpenSSL':
                require(item.get('officialCNA',0)>0,'missing official OpenSSL evidence')
        if scope in ('current-source','delivery-app'):
            expected_rows=inventory(manifest)
            if scope=='current-source':
                expected_rows+=inventory(manifest,tools=True)
            require(row['inventoryDigest']==digest(sorted(expected_rows,key=digest)), 'wrong inputs')
            by_name={r['rdpComponent']:r for r in expected_rows}
            for item in components:
                r=by_name[item['component']]
                require(item['sha256']==r['archiveSHA256'] and item['version']==r['version'] and
                        item['usage']==r['linkage'] and item['repository']==r['name'].split('github.com/')[1]
                        and (item['component']!='FreeRDP' or item['verifiedCommit']==r['revision']), 'version mismatch')
    if ('applicability' in coverage['current-source']
            or any(c.get('observations') for c in coverage['current-source']['components'])
            or any(f.get('nativeRecord') for f in report.get('findings',[]))):
        spec=importlib.util.spec_from_file_location('native_use',ROOT/'scripts/security-native-applicability.py')
        use=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(use)
        use.validate(report,root)
    return digest(coverage)

if __name__ == '__main__':
    import sys
    require(sys.argv[1:] == ['check'], 'expected check')
    manifest, fingerprint = source()
    print(f'Verified native RDP build inputs and {CURRENT_PATCH_COUNT} patches:', fingerprint)
