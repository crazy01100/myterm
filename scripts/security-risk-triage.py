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
TOOL_SCOPES = ('development', 'verification-tool', 'github-actions')
CONCRETE = ('affected', 'applicable', 'suspected-applicable', 'unresolved-critical')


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
    reviewed = {k for k, row in transfers.items() if row['releaseEffect'] == 'existing-policy'}
    if (len(by_id) != len(rules) or keep & transfers.keys()
            or keep | reviewed != by_id.keys()):
        raise ValueError('Transfer policy must preserve every release rule')
    for ident, row in transfers.items():
        if (row['severity'] not in ('low', 'moderate') or row['releaseEffect'] not in ('existing-policy', 'warn')
                or ident in reviewed and ('originVersions' in row or 'advisorySHA256' in row)
                or ident not in reviewed and (not row.get('originVersions')
                    or not re.fullmatch('[a-f0-9]{64}', row.get('advisorySHA256','')))):
            raise ValueError('Missing or ambiguous transfer evidence')
    return {i: by_id.get(i, r) for i, r in transfers.items()}


def configuration(root=ROOT, *, rules_out=None):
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
    rules = transfer_rules(data, root)
    if rules_out is not None:
        rules_out.update(rules)
    for row in data['projectRisks']:
        if row.get('status') not in ('applicable', 'suspected-applicable', 'unresolved-critical') or not row.get('reason'):
            raise ValueError('Invalid concrete project risk')
    seen=set()
    for transition in data.get('noticeTransitions',[]):
        old=transition['previous']
        ident=(old['source'],old['id'],old['contentSHA256'])
        if (ident in seen or type(transition['reviewPR']) is not int or transition['reviewPR']<1
                or set(old)!={'source','url','id','contentSHA256','feedSHA256','articleSHA256'}
                or hashlib.sha256(old['url'].encode()).hexdigest()!=old['id']
                or any(not re.fullmatch('[a-f0-9]{64}',old[field]) for field in ('feedSHA256','articleSHA256'))
                or hashlib.sha256((old['feedSHA256']+':'+old['articleSHA256']).encode()).hexdigest()!=old['contentSHA256']
                or transition['reviewedContentSHA256']!=old['feedSHA256']):
            raise ValueError('Invalid reviewed notice transition')
        seen.add(ident)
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


def can_return(report, previous, paths, root=ROOT):
    """Missing observations are not evidence that an old path was repaired."""
    if (not complete(report) or previous['protected'] or previous['environment']!=report['observedEnvironment']
            or report.get('stalePreviousScan') or report.get('publicationMode')=='additive'
            or report.get('vendorNotices',{}).get('checksComplete') is not True):
        return False
    old=set(previous['origins'])
    if not old <= set(report['observedOrigins']):
        return False
    coverage=report.get('originCoverage',{})
    for origin in old | paths:
        item=coverage.get(origin,{})
        if not any(row['id']==item.get('collector') and row.get('checksComplete') is True
                   for row in report['toolchainCoverage'].get('coverage',[])):
            return False
        if origin in paths:
            continue
        if item.get('closureEligible') is not True:
            return False
        if not any(row['id']==item.get('collector') and row.get('checksComplete') is True
                   and row.get('closureEligible') is True for row in report['toolchainCoverage'].get('coverage',[])):
            return False
        if origin=='project-npm' and not any(
                row.get('collector')=='npm-project' and row.get('status')=='complete'
                and row.get('lockSHA256')==hashlib.sha256((root/'package-lock.json').read_bytes()).hexdigest()
                and {'npm audit','GitHub global advisories'} <= set(row.get('sources',[]))
                for row in report.get('parentQueries',[])):
            return False
    return True


def runtime_candidate(report, finding, expanded, aliases):
    """Apply the same evidence threshold before first filing and on later transfers."""
    runtime = {'CPython':'python', 'Node.js':'node'}.get(finding['component'])
    if runtime is None or finding.get('scope') != 'development':
        return True
    receipt = report.get('runtimeAdvisories', {}).get(runtime, {})
    level = finding.get('severity')
    if (level not in ('low', 'moderate') or receipt.get('status') != 'complete' or receipt.get('collector') != runtime
            or finding.get('status') != 'needs-review' or finding.get('acceptedRisk')):
        return False
    ident = identity(finding)
    rows = [r for r in receipt.get('findings', []) if identity(r) == ident]
    raw = [r for r in expanded['findings'] if identity(r) == ident]
    proofs = [p for p in receipt.get('severityEvidence', []) if p['id'] == finding['id']]
    if any(p.get('notificationOnly') for p in proofs):
        return False
    if runtime == 'python':
        seen = {r['id'] for r in receipt['findings']}
        rule = aliases.get(finding['id'])
        if rule:
            # A partial origin, an alternate active ID or a platform decision
            # without its proof must never be silently transferred.
            if (not rule['candidate'] or rule['cve'] in seen or finding['version'] != '3.12.16'
                    or len(proofs) != 2 or {p['origin'] for p in proofs} != {
                        'python-runtime/cpython', 'security-tools/cpython'}
                    or len({digest({k:v for k,v in p.items() if k != 'origin'}) for p in proofs}) != 1
                    or any(p.get('version') != finding['version'] or p.get('cve') != rule['cve']
                           or p.get('psfSHA256') != rule['psfSHA256'] or not p.get('cnaSource')
                           or not all(re.fullmatch('[a-f0-9]{64}',p.get(k,'')) for k in ('aliasSHA256','psfBlobSHA256'))
                           for p in proofs)):
                return False
        elif any(a['cve'] == finding['id'] and (i in seen or not a['candidate']) for i,a in aliases.items()):
            return False
    # Neither a merged severity nor a single resolved origin can stand for the others.
    if (not rows or len(rows) != len(raw) or len(rows) != len(proofs)
            or any(r.get('severity') != level or r.get('matchBasis') != 'version-only'
                   or r.get('status') != 'needs-review' for r in rows + raw)):
        return False
    for p in proofs:
        if (p.get('lookupFailed') or p.get('severity') != level
                or not re.fullmatch('[a-f0-9]{64}', p.get('advisorySHA256',''))):
            return False
        if 'cnaSource' in p:
            if not re.fullmatch('[a-f0-9]{64}', p.get('cnaSHA256','')) or not p.get('rating'):
                return False
            stated = p['rating'].get('baseSeverity')
        else:
            stated = p.get('rawSeverity')
        if not isinstance(stated, str) or stated.strip().lower() not in (
                ('medium','moderate') if level == 'moderate' else ('low',)):
            return False
    sources = {(s['origin'], s['version']) for s in receipt['sources']}
    origins = {(o['origin'], v) for o in finding['environmentObservations'] for v in o['versions']}
    if origins != {(p, r['version']) for r in rows for p in r['dependencyPaths']} or not origins <= sources:
        return False
    return (all(r.get('queryComplete') is True for r in rows)
            and sorted(p for r in rows for p in r['dependencyPaths']) == sorted(p['origin'] for p in proofs))


def observation_digest(report, finding):
    """Scope an assessment to one exact set of consumers and observed versions."""
    matches = [(c['collector'], f) for c in report['collectionEvidence']['collectors']
               for f in c['findings'] if identity(f)==identity(finding)]
    runtime = report.get('runtimeAdvisories',{}).get({'CPython':'python','Node.js':'node'}.get(finding['component']),{})
    proof = [p for p in runtime.get('severityEvidence',[]) if p['id']==finding['id']]
    return digest({'environment': report['observedEnvironment'],'runtimeProof':sorted(proof,key=digest),
                   'release': report.get('releaseTag') if finding['scope']=='released-app' else None,
                   'finding': finding, 'sources': sorted(matches, key=digest)})


def confirmed_use(report, finding, root, context, assessments):
    # An issuer's "affected" field describes package versions only. The reviewed
    # project assessment must describe normal use, prerequisites and consequences.
    if (not complete(report) or report.get('stalePreviousScan')
            or report.get('publicationMode')=='additive' or finding.get('queryComplete') is False
            or report.get('vendorNotices',{}).get('checksComplete') is not True
            or finding.get('matchBasis')=='unresolved-version'):
        return None
    assessment = context.current_confirmation(finding, root, assessments=assessments)
    if not assessment:
        return None
    rows = [c for c in report['collectionEvidence']['collectors']
            if any(identity(f)==identity(finding) for f in c['findings'])]
    if (not rows or any(c['status']!='complete' for c in rows)
            or any(f.get('matchBasis')=='unresolved-version' or f.get('queryComplete') is False
                   for c in rows for f in c['findings'] if identity(f)==identity(finding))):
        return None
    if assessment['observationSHA256'] != observation_digest(report, finding):
        return None
    return assessment


def publication_decisions(report, rows, root, policy):
    """Determine notification independently of release and merge treatment."""
    spec=importlib.util.spec_from_file_location('risk_context',Path(__file__).with_name('security-risk-context.py'))
    context=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(context)
    retained = {identity(f) for f in policy['retainIndividual']}
    path=root/'Config/Security/impact-assessments.json'
    assessments={}
    if path.exists():
        document=json.loads(path.read_bytes())
        if path.is_symlink() or document['schemaVersion']!=1:
            raise ValueError('Invalid project assessments')
        for entry in document['assessments']:
            if entry['status']=='affected':
                assessments.setdefault(identity(entry),[]).append(entry)
    for row in rows:
        finding=report['findings'][row['findingIndex']]
        known=assessments.get(identity(finding),[])
        proof=confirmed_use(report, finding, root, context, known) if known else None
        if proof:
            row.pop('originalIssue',None)
            row.update(issueAction='confirmed', disposition='individual', releaseEffect='block',
                       confirmation=proof, reason=proof['reason'])
            continue
        if known:
            row.update(disposition='individual',releaseEffect='block',
                       reason='先前已確認的用途證據已變更，須重新核對。')
            row.pop('originalIssue',None)
        if identity(finding) in retained and not known:
            row['issueAction']='retain'
            continue
        # Legacy disposition describes the gate. Only issueAction authorizes
        # writes. Review-only observations are covered by the same receipt.
        candidate=row['disposition']=='candidate'
        row['issueAction']='candidate' if candidate else 'review'
        level=finding['severity']
        urgent=(not candidate or level in ('critical','high','unknown'))
        if not candidate:
            row.setdefault('reason','尚缺受影響功能、輸入條件或實際交付證據，須核對用途。')
        if finding['component']=='CPython':
            rt=report.get('runtimeAdvisories',{}).get('python',{})
            proofs=[p for p in rt.get('severityEvidence',[]) if p['id']==finding['id']]
            origins={o['origin'] for o in finding.get('environmentObservations',[])}
            if (len(proofs)==2 and origins=={p['origin'] for p in proofs}
                    =={'python-runtime/cpython','security-tools/cpython'}
                    and all(p.get('notificationOnly') and not p.get('lookupFailed')
                            and p.get('severity')==level and p.get('version')==finding['version']
                            and p.get('fixedVersion')==finding.get('fixedVersion') for p in proofs)
                    and len({digest({k:v for k,v in p.items() if k!='origin'}) for p in proofs})==1):
                p=proofs[0]
                row['officialRating']={'id':p['cve'],'severity':p['rating']['baseSeverity'],
                                       'score':p['rating']['baseScore'],'sourceSeverity':p['rawSeverity']}
                # A verified rating allows transfer for review only. No release
                # exception, including for an explicitly reported score of zero.
                prev=report.get('priorIssueBindings',{}).get(row['key'])
                if level=='info' and row['releaseEffect']=='existing-policy':
                    row['reason']='官方評分 NONE，仍須核對兩個環境實際使用的功能。'
                if (prev and not prev.get('manualClosure') and level in ('moderate','low','info')
                        and row['releaseEffect']=='existing-policy' and not finding.get('acceptedRisk')
                        and finding.get('matchBasis')=='version-only' and finding.get('queryComplete') is True
                        and rt.get('status')=='complete' and can_return(report,prev,origins,root)
                        and origins==set(finding['dependencyPaths'])
                        and all(o['environment']==report['observedEnvironment'] and o['versions']==[finding['version']]
                                for o in finding['environmentObservations'])
                        and {(s['origin'],s['version']) for s in rt['sources']}=={(o,finding['version']) for o in origins}):
                    row['originalIssue']=prev['number']
        row['priority']='urgent' if urgent else 'normal'
        row['nextCheck']='核對公告前提、實際用途與修補版本' if urgent else '追蹤版本及用途變動'


def build(report, root=ROOT, *, policy_out=None):
    rules = {}
    policy = configuration(root, rules_out=rules)
    if policy_out is not None:
        policy_out.update(policy)
    protected = {identity(r) for r in policy['retainIndividual']}
    explicit = {identity(r): r for r in policy['projectRisks']}
    migration = {identity(r): r['number'] for r in policy['migrationIssues'] + policy['reviewedTransfers']}
    reviewed = {identity(r): r for r in policy['reviewedTransfers']}
    release = release_policy()
    collectors = report.get('collectionEvidence', {}).get('collectors', [])
    expanded = [r for r in collectors if r.get('collector') == policy['candidateCollector']]
    baseline = {identity(f) for r in collectors if r.get('collector') != policy['candidateCollector']
                for f in r.get('findings', [])}
    eligible = (complete(report) and len(expanded) == 1 and expanded[0].get('status') == 'complete')
    versions = {}
    unresolved = set()
    if eligible:
        for raw in expanded[0]['findings']:
            ident = identity(raw)
            if raw.get('matchBasis') != 'version-only':
                unresolved.add(ident)
            versions.setdefault(ident, set()).update(v.strip() for v in raw['version'].split(','))
    env = report.get('observedEnvironment')
    observed = set(report.get('observedOrigins', []))
    links = report.get('priorIssueBindings', {})
    if links and (report.get('trackingVersion')!=1 or report.get('gateEvaluation',{}).get('purpose')!='monitor'):
        raise ValueError('Only a monitor report can reference a prior Issue')
    rows = []
    for index, finding in enumerate(report['findings']):
        ident = identity(finding)
        impact = finding.get('impact', {}).get('status')
        concrete = explicit.get(ident)
        row = {'findingIndex': index, 'key': key(finding), 'identity': list(ident),
               'disposition': 'individual', 'releaseEffect': 'existing-policy'}
        if concrete or impact in CONCRETE:
            row.update(releaseEffect='block', reason=(concrete or {}).get('reason', 'Concrete project impact requires review'))
        elif (eligible and ident not in baseline and ident not in protected
                and finding.get('scope') in TOOL_SCOPES
                and finding.get('matchBasis') == 'version-only'
                and ident not in unresolved and ident in versions
                and finding.get('queryComplete') is True
                and runtime_candidate(report, finding, expanded[0], policy['cpythonAliases'])):
            observations = finding.get('environmentObservations', [])
            paths = set(finding.get('dependencyPaths', []))
            if (env not in ('local', 'ci', 'deployment') or not observations or not paths or not paths <= observed
                    or {o.get('origin') for o in observations} != paths
                    or any(o.get('environment') != env or not o.get('versions') for o in observations)
                    or {v.strip() for v in finding['version'].split(',')} !=
                        {v for o in observations for v in o['versions']}):
                raise ValueError('Candidate environment/origin evidence is incomplete')
            if versions[ident] != {v.strip() for v in finding['version'].split(',')}:
                raise ValueError('Candidate omits a collected version')
            previous=links.get(row['key'])
            if previous and (previous.get('manualClosure') or ident in migration or not can_return(report,previous,paths,root)
                             or finding.get('acceptedRisk') or finding.get('severity') in ('critical','unknown')):
                rows.append(row)
                continue
            if ident in rules:
                # Aggregate overlapping observations only within one origin.
                # A new tool path is not covered by an older Issue transfer.
                if (release.observed_versions(finding, env) != rules[ident]['originVersions']
                        or finding.get('acceptedRisk') or finding.get('severity') != reviewed[ident]['severity']
                        or finding.get('url') != 'https://github.com/advisories/'+finding['id']):
                    rows.append(row)
                    continue
            effect = reviewed[ident]['releaseEffect'] if ident in reviewed else 'warn'
            row.update(disposition='candidate', releaseEffect=effect,
                       reason='版本命中；尚未建立受影響操作與正常專案用途的具體連結。不是已修補或不適用。')
            alias = policy['cpythonAliases'].get(finding['id']) if finding['component'] == 'CPython' else None
            if alias:
                history = '（歷史單 #'+str(alias['historyIssue'])+'）' if 'historyIssue' in alias else ''
                row['reason'] = alias['cve']+history+'。'+row['reason']
            if ident in migration:
                row['originalIssue'] = migration[ident]
            elif previous:
                row['originalIssue'] = previous['number']
        rows.append(row)
    publication_decisions(report,rows,root,policy)
    if report.get('rdpCoverage') and complete(report):
        release.load('security-native-applicability').attach(rows,report,root)
    return {'schemaVersion': 1, 'policySHA256': digest(policy), 'findingDigest': digest(report['findings']),
            'rawFindingDigest': digest(report.get('rawFindings', report['findings'])),
            'checksComplete': bool(eligible), 'grantsRiskException': False, 'rows': rows,
            'counts': {'observed': len(rows), 'candidates': sum(r['issueAction'] in ('candidate','review') for r in rows),
                       'individual': sum(r['issueAction'] in ('confirmed','retain') for r in rows),
                       'concreteBlocks': sum(r['releaseEffect'] == 'block' for r in rows)}}


def verify(report, root=ROOT, *, policy_out=None):
    value = report.get('riskTriage')
    if value is None:
        return None  # Legacy evidence has no candidate/notice exemption.
    if value != build(report, root, policy_out=policy_out):
        raise ValueError('Triage does not match current findings, provenance or policy')
    return value


def publication(report, root=ROOT):
    """One verified projection per writer. Never shared across jobs or scans."""
    policy = {}
    verify(report, root, policy_out=policy)
    payload = candidate_payload(report)
    return policy, payload


def candidates(report, root=ROOT):
    triage = verify(report, root)
    if triage is None:
        return []
    return [{**copy.deepcopy(row), 'finding': copy.deepcopy(report['findings'][row['findingIndex']])}
            for row in triage['rows'] if row['disposition'] == 'candidate']


def verify_transfers(rows, root, reader):
    """Check reviewed use and live advisories before changing an open Issue."""
    rules = {}
    configuration(root, rules_out=rules)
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
        # Reports retained before the split carry disposition only.
        if r.get('issueAction',r['disposition']) not in ('review','candidate'):continue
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


def require_saved(report, api, root=ROOT, *, projection=None, inventory=None, current=None):
    """Read the bot-owned aggregate before any candidate is suppressed/closed."""
    _, wanted = projection if projection is not None else publication(report, root)
    if not wanted and "monitorStateVersion" not in report:
        return None
    spec = importlib.util.spec_from_file_location('monitor_state', Path(__file__).with_name('security-monitor-state.py'))
    monitor_state = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(monitor_state)
    prefix = monitor_state.ISSUE_MARKER
    if inventory is None:
        inventory = api.pages('issues?state=open&creator=github-actions%5Bbot%5D')
    issues = [i for i in inventory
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
            or state.get('candidateDigest')!=digest(wanted)):
        raise ValueError('Candidate aggregate publication identity differs')
    if 'monitorStateVersion' in report:
        if (report['monitorStateVersion'] != 1 or not current or issue['number'] != AGGREGATE_ISSUE
                or current['summary'] != issue['body'] or state != monitor_state.summary_marker(current['status'])
                or wanted != candidate_payload(report) or len({r['key'] for r in wanted}) != len(wanted)):
            raise ValueError('Verified snapshot or summary readback differs from scan')
        return issue['number']
    verify_candidate_state(state, report, wanted)
    return issue['number']


def verify_candidate_state(state, report, wanted):
    if (state.get('triagePolicySHA256') != report['riskTriage']['policySHA256']
            or state.get('candidateDigest') != digest(wanted)):
        raise ValueError('Historical candidate identity differs')
    saved = {r['key']: r for r in state.get('candidates', [])}
    if (len(saved) != len(state.get('candidates', []))
            or state.get('candidateKeys') != [r['key'] for r in wanted]):
        raise ValueError('Candidate aggregate key set differs')
    for row in wanted:
        stored = saved.get(row['key'])
        if (stored is None or any(stored.get(k) != v for k,v in row.items() if k != 'findingIndex')
                or row['finding'] not in stored.get('observationHistory', [])):
            raise ValueError('Candidate aggregate differs from this scan')
