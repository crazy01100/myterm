"""Read-only release evidence. Never authorize a release or change Issue state.

Use a reviewed consumer set, exact advisory records and independent evidence for
each observed runtime. No decision based on a version, severity or Issue alone.
"""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import sysconfig
import zipfile


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    return sha(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def consumers(root):
    root = root.resolve()
    paths = sorted(p for base in (root/'scripts', root/'Native/RDP')
                   for p in base.rglob('*') if p.suffix in ('.py', '.sh'))
    require(paths and not any(p.is_symlink() or not p.resolve().is_relative_to(root)
                              for p in paths), 'Invalid Python consumer paths')
    files = {}
    for p in paths:
        raw = p.read_bytes()
        if p.suffix == '.py' or b'python' in raw.lower():
            files[str(p.relative_to(root))] = raw
    return files


def consumer_digest(files):
    return digest({name:sha(raw) for name,raw in files.items()})


def installed_sources(site, wheels, forbidden):
    # Wheel hashes bind native extensions too. Never import code being checked.
    expected = {}
    for path, pin in wheels:
        require(path.is_file() and not path.is_symlink() and sha(path.read_bytes()) == pin,
                'Missing or changed pinned wheel')
        with zipfile.ZipFile(path) as wh:
            for name in wh.namelist():
                if not name.endswith(('.py', '.so', '.pth')):
                    continue
                require(name not in expected, 'Overlapping wheel files')
                expected[name] = sha(wh.read(name))
    observed = {}
    for path in site.rglob('*'):
        require(not path.is_symlink(), 'Redirected installed source')
        if not path.is_file():
            continue
        require(path.suffix != '.pth' and path.stem not in ('sitecustomize', 'usercustomize'),
                'Unreviewed path hook')
        if path.suffix == '.pyc' and path.parent.name == '__pycache__':
            continue
        if path.suffix not in ('.py', '.so', '.pyc', '.zip', '.pyd', '.dylib'):
            continue
        raw = path.read_bytes()
        require(not any(token in raw for token in forbidden), 'Operation in installed tool')
        observed[path.relative_to(site).as_posix()] = sha(raw)
    require(expected and expected == observed, 'Installed caller set differs from wheels')
    return {'fileCount':len(expected), 'contentSHA256':digest(expected)}


def python_sources(root, version, load, forbidden):
    tools = load('python-toolchain')
    verifier = load('python-verifier-wheels')
    pins = tools.configuration(root)['packages']
    common = [(root/'.build/python-bootstrap'/row['url'].split('/')[-1], row['sha256'])
              for row in pins.values()]
    manifest = json.loads((root/'.build/python-verifier-install.json').read_bytes())
    allowed = verifier.configuration(root)
    selected = manifest['wheels']
    require(manifest.get('installed') is True and
            manifest.get('method') == 'verified-official-wheels-offline-pip' and
            all(w in allowed for w in selected) and
            len(selected) == len({w['name'] for w in selected}) and
            {w['name'] for w in selected} == {w['name'] for w in allowed},
            'Incomplete verifier install')
    extra = [(root/'.build/python-verifier-wheels'/w['filename'], w['sha256']) for w in selected]
    observed = {}
    for name, relative in tools.ROLES.items():
        prefix = tools.owned_path(root/relative, root)
        info = tools.inspect_environment(prefix/'bin/python3', root)
        site = Path(info['purelib'])
        require(info['python'] == version and Path(info['prefix']).resolve() == prefix and
                Path(info['basePrefix']).resolve() == Path(sys.base_prefix).resolve() and
                site.resolve().is_relative_to(prefix) and site.is_dir() and not site.is_symlink(),
                'Wrong Python origin')
        origin = Path(relative).name+'/cpython'
        observed[origin] = installed_sources(site, common + (extra if name == 'security-tools' else []), forbidden)
    return observed


def python_profile(root, profile, load):
    files = consumers(root)
    require(consumer_digest(files) == profile['consumersSHA256'], 'Python consumers changed')
    require(profile['component']=='CPython' and sys.version.split()[0] == profile['version']
            and Path(sys.prefix).resolve() in {root/'.build/python-runtime', root/'.build/security-tools'},
            'Interpreter changed')
    forbidden = []
    for name in profile['absentSymbols']:
        require(re.fullmatch(r'[A-Za-z_]\w+', name), 'Invalid reviewed symbol')
        forbidden.append(name.encode())
    require(forbidden and not any(token in raw for raw in files.values() for token in forbidden),
            'Reviewed operation is present')
    stdlib = Path(sysconfig.get_path('stdlib'))
    reviewed = profile['stdlibSHA256']
    require(reviewed and all(not Path(p).is_absolute() and '..' not in Path(p).parts
                             and isinstance(hashes, list) and sha((stdlib/p).read_bytes()) in hashes
                             for p, hashes in reviewed.items()),
            'Unreviewed runtime implementation')
    return python_sources(root, profile['version'], load, forbidden)


PROVIDERS = {'python': python_profile}


def matching_observation(report, finding, profile, rule):
    component, version = profile['component'], profile['version']
    origins = profile['origins']
    env = report['observedEnvironment']
    ident = finding['id']
    require(origins and len(set(origins))==len(origins) and
            env==('ci' if os.environ.get('GITHUB_ACTIONS')=='true' else 'local'),
            'Observed environment mismatch')
    require(finding['component'] == component and finding['version'] == version and
            finding['scope'] == 'development' and finding['status'] == 'needs-review'
            and finding['severity'] in ('info','low','moderate')
            and finding.get('matchBasis') == 'version-only' and finding.get('queryComplete') is True
            and not finding.get('impact') and not finding.get('acceptedRisk') and
            sorted(finding['dependencyPaths']) == sorted(origins), 'Tool identity or use changed')
    require(sorted(finding['environmentObservations'], key=lambda o:o['origin']) ==
            [{'origin':o, 'versions':[version], 'environment':env} for o in sorted(origins)]
            and set(origins) <= set(report['observedOrigins']), 'Origin, environment or version changed')
    def matches(rows):
        return [v for v in rows if v['id'] == ident and v['component'] == component]
    require(matches(report['rawFindings']) == [finding] == matches(report['findings']),
            'Overlapping or substituted finding')
    collectors = report['collectionEvidence']['collectors']
    expanded, = [c for c in collectors if c['collector']=='expanded-toolchain']
    require(all(c['status']=='complete' and (c is expanded or not matches(c['findings']))
                for c in collectors), 'Mixed or incomplete collectors')
    receipt = report['runtimeAdvisories'][profile['collector']]
    require(receipt['status']=='complete' and receipt['collector']==profile['collector'] and
            sorted((o['origin'],o['version']) for o in receipt['sources']) ==
            sorted((o,version) for o in origins), 'Missing current runtime proof')
    counts = matches(expanded['findings'])
    require(len(counts)==len(origins) and all(all(v[k]==finding[k] for k in
            ('version','status','scope','matchBasis','fixedVersion','severity','url')) for v in counts),
            'Mixed collector observations')
    raw = matches(receipt['findings'])
    require(sorted(raw, key=lambda f:f['dependencyPaths']) ==
            [dict(finding, dependencyPaths=[o], environmentObservations=[
             {'origin':o,'versions':[version],'environment':env}]) for o in sorted(origins)],
            'Incomplete runtime path coverage')
    proofs = [p for p in receipt['severityEvidence'] if p['id']==ident]
    require(sorted(p['origin'] for p in proofs)==sorted(origins) and all(
        not p.get('lookupFailed') and p.get('severity')==finding['severity'] and
        p.get('version')==version and p.get('fixedVersion')==finding.get('fixedVersion') and
        digest({k:v for k,v in p.items() if k!='origin'})==rule['evidenceSHA256']
        for p in proofs), 'Advisory or affected range changed')


def evaluate(report, triage, config, root, load):
    """Recompute locally. Historic and supplied summaries are not authority."""
    checks = []
    origins_by_profile = {}
    for row in triage['rows']:
        if row.get('issueAction')!='review' or row['releaseEffect']!='existing-policy':
            continue
        finding = report['findings'][row['findingIndex']]
        if finding['scope'] != 'development' or finding.get('matchBasis') != 'version-only':
            continue
        result = {'findingIndex':row['findingIndex'], 'key':row['key'], 'id':finding['id'],
                  'scope':finding['scope'], 'status':'unverified'}
        checks.append(result)
        profiles = [(p,r) for p in config for r in p['operations']
                    if (p['component'],r['advisory'])==(finding['component'],finding['id'])]
        if not profiles:
            result['reason'] = 'No reviewed evidence excludes this operation. Existing release checks still apply.'
            continue
        (profile, rule), = profiles
        try:
            require(triage['checksComplete'] is True and report['scanStatus']=='complete'
                    and report['toolchainCoverage']['checksComplete'] is True
                    and report['packageMonitoring']['queriesComplete'] is True
                    and report['vendorNotices']['checksComplete'] is True
                    and not report['errors'] and not report.get('coverageGaps')
                    and not report.get('coverageErrors') and not report.get('conditionalBlocks')
                    and not report.get('stalePreviousScan') and report.get('publicationMode')!='additive'
                    and report['sourceReview']['sourceVerified'] is True
                    and report['sourceReview']['localChanges'] is False, 'Incomplete source or coverage')
            matching_observation(report, finding, profile, rule)
            verify = PROVIDERS.get(profile['collector'])
            require(verify is not None, 'Unsupported runtime evidence')
            profile_id = digest(profile)
            if profile_id not in origins_by_profile:
                origins_by_profile[profile_id] = verify(root, profile, load)
            verified = origins_by_profile[profile_id]
            require(sorted(verified)==sorted(profile['origins']), 'Unverified consumer path')
            if rule['proof']=='operation-absent':
                require(rule['symbol'] in profile['absentSymbols'], 'Unreviewed operation')
            elif rule['proof']=='guarded-response-framing':
                # Both interpreters and the exact reviewed entry points were
                # verified above. Recheck the live opener without any traffic.
                require(verify is python_profile and
                        {'http/client.py','urllib/request.py','ssl.py'} <= set(profile['stdlibSHA256']),
                        'Unverified HTTP implementation')
                tools = load('python-toolchain')
                opener = tools.https_opener(root)
                guard = opener.process_response['https'][0]
                require(type(guard) is tools.ResponseGuard and
                        opener.handle_open['default'][0] is guard, 'Missing response guard')
            else:
                raise ValueError('Unsupported operation proof')
            result.update(status='verified', proof=rule['proof'], origins=verified,
                          commit=report['sourceReview']['checkoutCommit'],
                          environment=report['observedEnvironment'], profileSHA256=profile_id,
                          evidenceSHA256=rule['evidenceSHA256'], reason=rule['reason'])
        except (OSError, KeyError, IndexError, TypeError, ValueError, http.client.HTTPException,
                subprocess.SubprocessError, zipfile.BadZipFile) as exc:
            # Keep the finding unresolved. Never include local paths in reports.
            result['reason'] = str(exc) if type(exc) is ValueError else 'Tool evidence unavailable'
    return checks
