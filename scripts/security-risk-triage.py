#!/usr/bin/env python3
"""Separate complete tool-version observations from project risk and publication.

No finding is removed, accepted, or declared inapplicable. Candidate status
never substitutes for provenance, source integrity, or mandatory stage checks.
"""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
CONFIG = 'Config/Security/risk-triage.json'
FIELDS = ('id', 'component', 'scope')
AGGREGATE_ISSUE = 183
NPM_GLOB = ('GHSA-qxr8-q827-836c', 'glob', 'development')


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def identity(f):
    return tuple(f.get(k) for k in FIELDS)


def key(f):
    return digest(list(identity(f)))


def release_policy():
    spec = importlib.util.spec_from_file_location('release', Path(__file__).with_name('security-release-policy.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def transfer_rules(policy, root):
    rules = json.loads((root/'Config/Security/release-decisions.json').read_bytes())['rules']
    by_id = {identity(r): r for r in rules}
    keep = {identity(r) for r in policy['retainIndividual']}
    transfers = {identity(r): r for r in policy['reviewedTransfers']}
    if (len(by_id) != len(rules) or len(keep) != 3 or keep & transfers.keys()
            or transfers.keys() - by_id.keys() != {NPM_GLOB}
            or transfers[NPM_GLOB]['number'] != 228
            or keep | (transfers.keys() - {NPM_GLOB}) != by_id.keys()
            or {r['number'] for r in transfers.values()} != {121,187,188,189,190,228}):
        raise ValueError('Reviewed transfers must preserve the eight release rules')
    # Five records continue to use the exact release evidence. #228 already
    # belonged to the aggregate and has no release classification of its own.
    return {i: by_id.get(i, r) for i, r in transfers.items()}


def configuration(root=ROOT):
    path = root / CONFIG
    if path.is_symlink():
        raise ValueError('Redirected triage policy')
    data = json.loads(path.read_bytes())
    if (data.get('schemaVersion') != 1 or data.get('policy') != 'project-tool-candidates'
            or data.get('grantsRiskException') is not False
            or data.get('candidateCollector') != 'expanded-toolchain'):
        raise ValueError('Invalid tool triage policy')
    for field in ('retainIndividual', 'migrationIssues', 'reviewedTransfers', 'projectRisks'):
        rows = data[field]
        if (not isinstance(rows, list) or len(rows) > 1000
                or len({identity(r) for r in rows}) != len(rows)
                or any(not all(isinstance(r.get(k), str) and r[k] for k in FIELDS) for r in rows)):
            raise ValueError('Invalid triage identities')
    migrations = data['migrationIssues'] + data['reviewedTransfers']
    if (any(type(r.get('number')) is not int or r['number'] < 1 for r in migrations)
            or len({r['number'] for r in migrations}) != len(migrations)
            or len({identity(r) for r in migrations}) != len(migrations)
            or {identity(r) for r in migrations} & {identity(r) for r in data['retainIndividual']}):
        raise ValueError('Invalid migration Issue')
    transfer_rules(data, root)
    for row in data['projectRisks']:
        if row.get('status') not in ('applicable', 'suspected-applicable', 'unresolved-critical') or not row.get('reason'):
            raise ValueError('Invalid concrete project risk')
    for n in data['preannouncements']:
        if (n.get('source') != 'node-blog' or n.get('runtime') != 'node'
                or not re.fullmatch(r'https://nodejs\.org/en/blog/vulnerability/[a-z0-9-]+', n.get('url', ''))
                or any(not re.fullmatch('[a-f0-9]{64}', n.get(k, '')) for k in ('id', 'contentSHA256', 'feedSHA256', 'articleSHA256'))
                or not re.fullmatch(r'24\.\d+\.\d+', n.get('runtimeVersion', ''))):
            raise ValueError('Invalid reviewed preannouncement')
    return data


def complete(report):
    return (report.get('scanStatus') == 'complete' and report.get('errors') == []
            and not report.get('coverageErrors') and not report.get('coverageGaps')
            and report.get('toolchainCoverage', {}).get('checksComplete') is True
            and report.get('packageMonitoring', {}).get('queriesComplete') is True
            and report.get('sourceReview', {}).get('sourceVerified') is True)


def build(report, root=ROOT):
    policy = configuration(root)
    protected = {identity(r) for r in policy['retainIndividual']}
    explicit = {identity(r): r for r in policy['projectRisks']}
    migration = {identity(r): r['number'] for r in policy['migrationIssues'] + policy['reviewedTransfers']}
    rules = transfer_rules(policy, root)
    release = release_policy()
    collectors = report.get('collectionEvidence', {}).get('collectors', [])
    expanded = [r for r in collectors if r.get('collector') == policy['candidateCollector']]
    baseline = {identity(f) for r in collectors if r.get('collector') != policy['candidateCollector']
                for f in r.get('findings', [])}
    eligible = (complete(report) and len(expanded) == 1 and expanded[0].get('status') == 'complete')
    expanded_matches = {identity(f): f for f in expanded[0]['findings']} if eligible else {}
    unresolved = set()
    if eligible:
        unresolved = {identity(f) for f in expanded[0]['findings'] if f.get('matchBasis') != 'version-only'}
    env = report.get('observedEnvironment')
    observed = set(report.get('observedOrigins', []))
    rows = []
    for index, finding in enumerate(report['findings']):
        ident = identity(finding)
        impact = finding.get('impact', {}).get('status')
        concrete = explicit.get(ident)
        row = {'findingIndex': index, 'key': key(finding), 'identity': list(ident),
               'disposition': 'individual', 'releaseEffect': 'existing-policy'}
        if concrete or impact in ('affected', 'applicable', 'suspected-applicable', 'unresolved-critical'):
            row.update(releaseEffect='block', reason=(concrete or {}).get('reason', 'Concrete project impact requires review'))
        elif (eligible and ident not in baseline and ident not in protected
                and finding.get('scope') in ('development', 'verification-tool', 'github-actions')
                and finding.get('matchBasis') == 'version-only'
                and expanded_matches.get(ident, {}).get('matchBasis') == 'version-only'
                and finding.get('queryComplete') is True):
            observations = finding.get('environmentObservations', [])
            paths = set(finding.get('dependencyPaths', []))
            if (env not in ('local', 'ci', 'deployment') or not observations or not paths or not paths <= observed
                    or {o.get('origin') for o in observations} != paths
                    or any(o.get('environment') != env or not o.get('versions') for o in observations)
                    or {v.strip() for v in finding['version'].split(',')} !=
                        {v for o in observations for v in o['versions']}):
                raise ValueError('Candidate environment/origin evidence is incomplete')
            if ident in rules:
                # Aggregate overlapping observations only within one origin.
                # A new tool path is not covered by an older Issue transfer.
                if (ident in unresolved or release.observed_versions(finding, env) != rules[ident]['originVersions']
                        or finding.get('acceptedRisk') or finding.get('severity') != ('low' if migration[ident]==121 else 'moderate')
                        or finding.get('url') != 'https://github.com/advisories/'+finding['id']):
                    rows.append(row)
                    continue
            effect = 'existing-policy' if ident in rules and ident != NPM_GLOB else 'warn'
            row.update(disposition='candidate', releaseEffect=effect,
                       reason='版本命中；尚未建立受影響操作與正常專案用途的具體連結。不是已修補或不適用。')
            if ident in migration:
                row['originalIssue'] = migration[ident]
        rows.append(row)
    return {'schemaVersion': 1, 'policySHA256': digest(policy), 'findingDigest': digest(report['findings']),
            'rawFindingDigest': digest(report.get('rawFindings', report['findings'])),
            'checksComplete': bool(eligible), 'grantsRiskException': False, 'rows': rows,
            'counts': {'observed': len(rows), 'candidates': sum(r['disposition'] == 'candidate' for r in rows),
                       'individual': sum(r['disposition'] == 'individual' for r in rows),
                       'concreteBlocks': sum(r['releaseEffect'] == 'block' for r in rows)}}


def verify(report, root=ROOT):
    value = report.get('riskTriage')
    if value is None:
        return None  # Legacy evidence has no candidate/notice exemption.
    if value != build(report, root):
        raise ValueError('Triage does not match current findings, provenance or policy')
    return value


def candidates(report, root=ROOT):
    triage = verify(report, root)
    if triage is None:
        return []
    return [{**copy.deepcopy(row), 'finding': copy.deepcopy(report['findings'][row['findingIndex']])}
            for row in triage['rows'] if row['disposition'] == 'candidate']


def verify_transfers(rows, root, reader):
    """Check reviewed use and live advisories before changing an open Issue."""
    data = configuration(root)
    rules = transfer_rules(data, root)
    selected = [rules[identity(r['finding'])] for r in rows if identity(r['finding']) in rules]
    if not selected:
        return
    release = release_policy()
    policy = release.policy(root)
    release.verify_sources(root, policy)
    release.action_assets(root, policy)
    release.npm_asset(root, policy)
    records = {}
    for rule in selected:
        name = rule['id']
        if name not in records:
            records[name] = reader('advisories/'+name)
        record = records[name]
        if record.get('withdrawn_at') or release.advisory_digest(record) != rule['advisorySHA256']:
            raise ValueError('Transfer advisory evidence changed: '+name)


def candidate_payload(report):
    """Canonical publication projection; no I/O, also used by receipt readers."""
    value=report.get('riskTriage')
    if value is None:return []
    if (value.get('schemaVersion')!=1 or value.get('grantsRiskException') is not False
            or value.get('findingDigest')!=digest(report['findings'])):
        raise ValueError('Candidate receipt finding identity differs')
    rows=[]
    for r in value['rows']:
        if r['disposition']!='candidate':continue
        f=report['findings'][r['findingIndex']]
        if r['key']!=key(f):raise ValueError('Candidate receipt key differs')
        rows.append({**{k:v for k,v in r.items() if k!='findingIndex'},'finding':f})
    return sorted(rows,key=lambda r:r['key'])


def preannouncement(notice, report, root=ROOT):
    # Only this reviewed content can remain a preannouncement. New details or
    # missing queries cannot inherit its treatment via title/keyword matching.
    if not complete(report) or report.get('vendorNotices', {}).get('checksComplete') is not True:
        return False
    for row in configuration(root)['preannouncements']:
        if all(notice.get(k) == row[k] for k in ('id', 'source', 'url', 'contentSHA256', 'feedSHA256', 'articleSHA256')):
            pinned = json.loads((root/'Config/Security/node-tools.json').read_text())['nodeVersion']
            node = report.get('runtimeAdvisories', {}).get('node', {})
            expected = [{'origin': 'node-runtime/node', 'version': row['runtimeVersion']}]
            if pinned != row['runtimeVersion'] or node.get('status') != 'complete' or node.get('sources') != expected:
                raise ValueError('Reviewed preannouncement runtime evidence differs')
            return True
    return False


def owned_transfer(snapshot):
    row = snapshot.get('candidateTransfer', {})
    return (row.get('kind') == 'candidate-monitoring' and type(row.get('aggregateIssue')) is int
            and row['aggregateIssue'] > 0 and row.get('key') == key(snapshot.get('finding', {})))


def require_saved(report, api, root=ROOT):
    """Read the bot-owned aggregate before any candidate is suppressed/closed."""
    wanted = candidates(report, root)
    if not wanted:
        return None
    spec = importlib.util.spec_from_file_location('monitor_state', Path(__file__).with_name('security-monitor-state.py'))
    monitor_state = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(monitor_state)
    prefix = monitor_state.ISSUE_MARKER
    issues = [i for i in api.pages('issues?state=open&creator=github-actions%5Bbot%5D')
              if i.get('state') == 'open' and i.get('user', {}).get('login') == 'github-actions[bot]'
              and i.get('body', '').startswith(prefix) and 'pull_request' not in i]
    if len(issues) != 1:
        raise ValueError('Candidate aggregate has not been saved')
    issue = api.request('issues/'+str(issues[0]['number']))
    if (issue.get('number') != issues[0]['number'] or 'pull_request' in issue
            or issue.get('user', {}).get('login') != 'github-actions[bot]' or issue.get('state') != 'open'
            or not issue.get('body', '').startswith(prefix)):
        raise ValueError('Candidate aggregate readback changed')
    state = monitor_state.read_state(issue['body'])
    if (state.get('triagePolicySHA256')!=report['riskTriage']['policySHA256']
            or state.get('candidateDigest')!=digest(candidate_payload(report))):
        raise ValueError('Candidate aggregate publication identity differs')
    saved = {r['key']: r for r in state.get('candidates', [])}
    if (len(saved) != len(state.get('candidates', []))
            or state.get('candidateKeys') != [r['key'] for r in candidate_payload(report)]):
        raise ValueError('Candidate aggregate key set differs')
    for row in wanted:
        stored = saved.get(row['key'])
        if (stored is None or any(stored.get(k) != v for k,v in row.items() if k != 'findingIndex')
                or row['finding'] not in stored.get('observationHistory', [])):
            raise ValueError('Candidate aggregate differs from this scan')
    return issue['number']
