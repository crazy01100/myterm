#!/usr/bin/env python3
"""Synchronize completed scans to bot-owned risk Issues; public posting is opt-in."""
import argparse
import datetime as dt
import hashlib
import importlib.util
import html
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

BOT = 'github-actions[bot]'
MARKER = re.compile(r'^<!-- myterm-security-risk:v1 key=([0-9a-f]{64}) digest=([0-9a-f]{64}) -->\n')
SCOPES = {'current-source':'目前來源', 'released-app':'已發布 App', 'development':'開發工具', 'verification-tool':'驗簽工具', 'github-actions':'GitHub Actions'}
LEVELS = {'critical':'嚴重風險', 'high':'高風險', 'moderate':'中風險', 'medium':'中風險', 'low':'低風險', 'unknown':'待確認'}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def safe(value):
    return html.escape(str(value)).replace('@', '&#64;')


def verification_links(report, environ):
    commit=report.get('sourceReview',{}).get('checkoutCommit','')
    run=environ.get('GITHUB_RUN_ID','')
    if (environ.get('GITHUB_REPOSITORY')=='crazy01100/myterm'
            and re.fullmatch('[a-f0-9]{40}',commit) and re.fullmatch('[1-9][0-9]*',run)):
        base='https://github.com/crazy01100/myterm/'
        return '\n\n[驗證來源]('+base+'commit/'+commit+')／[正式監測]('+base+'actions/runs/'+run+')。'
    return ''


def validate_report(report, now=None, additive=False):
    load('security-pip-applicability').validate_envelope(report)
    load('security-openssl-supplier').validate_envelope(report)
    load('security-project-applicability').validate_envelope(report)
    load('security-sparkle-applicability').validate_envelope(report)
    now = now or dt.datetime.now(dt.timezone.utc)
    incomplete=report.get('scanStatus')!='complete' or report.get('errors')!=[] or report.get('toolchainCoverage',{}).get('checksComplete',True) is not True
    if additive:
        review=report.get('sourceReview',{})
        if (review.get('sourceVerified') is not True or review.get('grantsRiskException') is not False or
                not re.fullmatch('[a-f0-9]{64}',review.get('policySHA256',''))):
            raise ValueError('Additive reporting requires verified approved source policy')
        if report.get('scanStatus') not in ('complete','failed') or not isinstance(report.get('errors'),list):
            raise ValueError('Invalid partial scan envelope')
    if report.get('schemaVersion') != 1 or incomplete and not additive:
        raise ValueError('Scan incomplete; existing risk Issues must remain unchanged')
    if not isinstance(report.get('findings'), list) or (not report.get('releaseTag') and
            (not additive or any(f.get('scope')=='released-app' for f in report['findings']))):
        raise ValueError('A complete source-and-release monitor report is required')
    if not additive and 'toolchainCoverage' in report and report['toolchainCoverage'].get('checksComplete') is not True:
        raise ValueError('Required toolchain checks are incomplete')
    checked = dt.datetime.fromisoformat(report['checkedAt'])
    if checked.tzinfo is None or not 0 <= (now-checked).total_seconds() <= 1800:
        raise ValueError('Report is stale or has an invalid timestamp')
    for f in report['findings']:
        if not all(isinstance(f.get(k), str) and f[k] for k in ['id','component','version','severity','scope','status','url']):
            raise ValueError('Invalid finding fields')
        if f['scope'] not in SCOPES or f['status'] not in ['affected', 'needs-review']:
            raise ValueError('Unknown finding scope/status')
        if not re.fullmatch(r'https://(?:github\.com/[A-Za-z0-9_./-]+|osv\.dev/vulnerability/[A-Za-z0-9_-]+|openssl-library\.org/news/secjson/cve-[0-9]{4}-[0-9]+\.json|openjdk\.org/groups/vulnerability/advisories/[0-9]{4}-[0-9]{2}-[0-9]{2})', f['url']):
            raise ValueError('Unexpected advisory URL')
        for observation in f.get('environmentObservations',[]):
            if (observation.get('environment') not in ('local','ci','deployment') or
                    not re.fullmatch(r'[A-Za-z0-9@._+-][A-Za-z0-9@._/+-]{0,199}',observation.get('origin','')) or
                    not isinstance(observation.get('versions'),list) or not observation['versions'] or
                    any(not isinstance(v,str) or not re.fullmatch(r'[A-Za-z0-9._+-]{1,128}',v) for v in observation['versions'])):
                raise ValueError('Invalid environment observation')


def merge_observations(*groups):
    combined={}
    for group in groups:
        for observation in group:
            key=(observation['environment'],observation['origin'])
            combined.setdefault(key,set()).update(observation['versions'])
    return [{'environment':env,'origin':origin,'versions':sorted(versions)}
            for (env,origin),versions in sorted(combined.items())]


def normalize_observations(finding):
    if finding.get('environmentObservations'):
        finding['environmentObservations']=merge_observations(finding['environmentObservations'])
        versions={v.strip() for v in finding['version'].split(',')}
        versions.update(v for o in finding['environmentObservations'] for v in o['versions'])
        finding['version']=', '.join(sorted(versions))


def risks(report):
    result = {}
    for f in report['findings']:
        key = digest([f[k] for k in ['id','component','scope']])
        snapshot = dict(f)
        normalize_observations(snapshot)
        if f['scope'] == 'released-app': snapshot['releaseTag'] = report['releaseTag']
        if key in result: raise ValueError('Ambiguous duplicate risk identity')
        result[key] = snapshot
    return result


def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+'.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


fmt=load('security-issue-format')
render=fmt.render


class GitHub:
    def __init__(self, repo):
        self.repo = repo
        self.next_write_at = 0.0

    def request(self, path, method='GET', payload=None):
        endpoint = 'repos/'+self.repo+('/'+path if path else '')
        cmd = [str(Path(__file__).resolve().parent/'project-gh.sh'),'api',endpoint,'--method',method]
        if payload is not None: cmd += ['--input','-']
        mutating=method not in ('GET','HEAD','OPTIONS')
        if mutating:
            remaining=self.next_write_at-time.monotonic()
            if remaining>0:time.sleep(remaining)
        try:
            result = subprocess.run(cmd, input=None if payload is None else json.dumps(payload), capture_output=True, text=True, timeout=60)
        finally:
            if mutating:self.next_write_at=time.monotonic()+1.0
        if result.returncode:
            status=re.search(r'HTTP ([0-9]{3})',result.stderr or '')
            detail=' HTTP '+status[1] if status else ''
            if 'rate limit' in (result.stderr or '').lower():detail+=' (rate-limited)'
            raise RuntimeError(f'GitHub {method} {path.split("?")[0]} failed{detail}; risk tracking is incomplete')
        return json.loads(result.stdout) if result.stdout.strip() else None

    def pages(self, path):
        result = []
        for page in range(1, 101):
            items = self.request(path+('&' if '?' in path else '?')+f'per_page=100&page={page}')
            if not isinstance(items,list): raise ValueError('Unexpected GitHub list response')
            result.extend(items)
            if len(items)<100: return result
        raise ValueError('GitHub pagination limit reached')


def reopen_owned_applicability(report, current, api, helper, *, apply=False, environ=None, allow_public=False):
    """Signal drift without changing Issue state. Only synchronize can reopen."""
    helper.validate_envelope(report)
    source=report.get('sourceReview',{});env=os.environ if environ is None else environ
    stamp=dt.datetime.fromisoformat(report['checkedAt'])
    if (source.get('sourceVerified') is not True or source.get('grantsRiskException') is not False
            or not re.fullmatch('[a-f0-9]{64}',source.get('policySHA256',''))
            or stamp.tzinfo is None or not 0 <= (dt.datetime.now(dt.timezone.utc)-stamp).total_seconds() <= 1800):
        raise ValueError('Fresh source verification required for conservative reopen')
    metadata=api.request('')
    if metadata.get('private') is not True and (metadata.get('private') is not False or not allow_public):
        raise ValueError('Public risk updates require explicit opt-in')
    if apply and (env.get('GITHUB_REPOSITORY')!=helper.REPO or env.get('GITHUB_ACTIONS')!='true'
                  or env.get('GITHUB_EVENT_NAME') not in ('schedule','workflow_dispatch')
                  or metadata.get('default_branch')!='main' or env.get('GITHUB_REF')!='refs/heads/main'):
        raise ValueError('Conservative reopen requires the original main monitor')
    changes=[]
    for row in current['outcomes']:
        if row['status']=='not-affected':continue
        if getattr(helper,'TRACKING_NAME',None)=='picomatch' and row['status']=='withdrawn':continue
        number=helper.issue_number(row) if hasattr(helper,'issue_number') else helper.SCOPES[row['scope']]
        issue=api.request(f'issues/{number}')
        if (issue.get('number')!=number or 'pull_request' in issue
                or issue.get('user',{}).get('login')!=BOT or issue.get('state')!='closed'
                or issue.get('state_reason')!='not_planned'):continue
        marker=MARKER.match(issue.get('body') or '')
        if not marker:continue
        old=fmt.parse_issue(issue)
        if not helper.owned_resolution(old,number):continue
        f=old['finding'];key=digest([f[k] for k in ['id','component','scope']])
        if key!=marker[1]:raise ValueError('Previous applicability Issue identity differs')
        # A lost proof is urgent, not affirmative evidence of project use.
        # The gate and the independent health workflow still fail on drift.
        changes.append({'action':'review-applicability','number':number,'reason':row['reason']})
        if apply:
            print(f'::warning::Applicability needs review for Issue #{number}; keep required checks.')
    return changes


def reopen_sparkle(report, current, api, *, apply=False, environ=None, allow_public=False):
    return reopen_owned_applicability(report,current,api,load('security-sparkle-applicability'),
                                     apply=apply,environ=environ,allow_public=allow_public)


def check_sparkle_for_publication(report, api, *, apply=False, environ=None, allow_public=False, root=None):
    helper=load('security-sparkle-applicability')
    if 'sparkleApplicability' not in report:return [],False
    helper.validate_envelope(report)
    current=helper.evaluate(report,root or Path(__file__).resolve().parents[1])
    changed=helper.digest(current)!=helper.digest(report['sparkleApplicability'])
    if changed:
        old={(r['id'],r['scope']):r for r in report['sparkleApplicability']['outcomes']}
        for r in current['outcomes']:
            if helper.digest(r)!=helper.digest(old.get((r['id'],r['scope']))):
                r.update(status='needs-review',evidenceStatus='changed',reason='掃描後適用性證據已變更，原結論不可沿用；須重新取得完整證據。')
    return reopen_sparkle(report,current,api,apply=apply,environ=environ,allow_public=allow_public),changed


def check_picomatch_for_publication(report, api, *, apply=False, environ=None, allow_public=False, root=None):
    if report.get('picomatchReviewRequested') is not True:return [],False
    helper=load('security-picomatch-applicability');helper.validate_envelope(report)
    current,changed=helper.publication_state(report,root or Path(__file__).resolve().parents[1])
    return reopen_owned_applicability(report,current,api,helper,apply=apply,environ=environ,
                                      allow_public=allow_public),changed


def issue_fingerprint(issue):
    return digest([issue[k] for k in ('number','state','title','body')])


def binding_index(report, triage, policy):
    sources={}
    for collector in report['collectionEvidence']['collectors']:
        for finding in collector['findings']:
            sources.setdefault(triage.key(finding),set()).add(collector['collector'])
    fixed={triage.key(row) for field in ('retainIndividual','reviewedTransfers','migrationIssues')
           for row in policy[field]}
    blocked={r['key'] for r in report['riskTriage']['rows'] if r['releaseEffect']=='block'}
    return sources,fixed,blocked


def record_binding(report, issue, links, triage, policy, index):
    """Enroll only newly issued bot records and previously verified identities."""
    f=fmt.parse_issue(issue)['finding']
    key=triage.key(f)
    collectors,fixed,blocked=index
    if f['scope'] not in triage.TOOL_SCOPES or key in fixed:
        return
    previous=links.get(key,{})
    if previous and previous['number']!=issue['number']:
        raise ValueError('Original Issue changed')
    origins=set(previous.get('origins',[]))
    origins.update(o['origin'] for o in f.get('environmentObservations',[]))
    sources=collectors.get(key,set())
    if 'npm-project' in sources:
        origins.add('project-npm')
    if not origins:
        return
    env=report['observedEnvironment']
    protected=bool(previous.get('protected') or f.get('acceptedRisk') or
                   f.get('impact',{}).get('status') in triage.CONCRETE or
                   key in blocked or
                   sources - {'npm-project',policy['candidateCollector']} or not sources or
                   previous.get('environment',env)!=env or
                   any(o['environment']!=env for o in f.get('environmentObservations',[])))
    links[key]={'number':issue['number'],'snapshot':issue_fingerprint(issue),
                'environment':env,'origins':sorted(origins),'protected':protected}


def manual_completion(report, api, repo, issue, key, binding, prior):
    """Reconcile state only. Never infer applicability or a repair from closure."""
    review=load('security-source-review')
    number=binding['number']
    current=api.request(f'issues/{number}')
    actor=current.get('closed_by')
    if (repo.get('full_name')!=review.REPOSITORY or repo.get('default_branch')!='main'
            or not review.is_maintainer(actor) or current.get('number')!=number
            or current.get('repository_url')!='https://api.github.com/repos/'+review.REPOSITORY
            or current.get('user',{}).get('login')!=BOT or 'pull_request' in current
            or current.get('state')!='closed' or current.get('state_reason')!='completed'
            or current.get('closed_at')!=issue.get('closed_at')
            or issue_fingerprint(current)!=issue_fingerprint(issue)
            or issue_fingerprint(dict(current,state='open'))!=binding['snapshot']
            or digest([prior['finding'][k] for k in ('id','component','scope')])!=key):
        raise ValueError('Unverified manual completion')
    # The pinned owner has repository administration by definition. For any
    # future organization repository require an explicit maintainer role.
    if not review.is_maintainer(repo.get('owner')):
        role=api.request('collaborators/'+actor['login']+'/permission')
        if not review.is_maintainer(role.get('user')) or role.get('role_name') not in ('maintain','admin'):
            raise ValueError('Manual completion requires a maintainer')
    events=[e for e in api.pages(f'issues/{number}/events') if e.get('event') in ('closed','reopened')]
    event=events[-1] if events else {}
    closed=dt.datetime.fromisoformat(current['closed_at'])
    if (event.get('event')!='closed' or not review.is_maintainer(event.get('actor'))
            or type(event.get('id')) is not int or event['id']<=0
            or event.get('created_at')!=current['closed_at']
            or not dt.datetime.fromisoformat(prior['checkedAt'])<=closed<=dt.datetime.fromisoformat(report['checkedAt'])):
        raise ValueError('Manual close event differs from verified Issue')
    return {**binding,'snapshot':issue_fingerprint(current),
            'manualClosure':{'previousSnapshot':binding['snapshot'],'closedAt':current['closed_at'],
                             'eventId':event['id'],'actorId':actor['id']}}


def human_intervention(issue, api, comments):
    if (issue.get('locked') or issue.get('assignees') or issue.get('labels') or issue.get('milestone')
            or any(c.get('user',{}).get('login')!=BOT for c in comments)):
        return True
    events=api.pages(f"issues/{issue['number']}/events")
    return any(e.get('event') in ('closed','reopened','renamed','labeled','assigned','locked','milestoned')
               and (e.get('actor') or {}).get('login')!=BOT for e in events)


def synchronize(report, api, apply=False, environ=None, allow_public=False, refresh_format=False,
                enrich=None, root=None, bindings_out=None, checkpoint=None):
    root=root or Path(__file__).resolve().parents[1]
    triage=load('security-risk-triage')
    projection=triage.publication(report,root)
    policy, payload=projection
    candidate_rows={r['key']:r for r in payload}
    tracking=report.get('trackingVersion')==1
    links=dict(report.get('priorIssueBindings',{}))
    if tracking:
        load('security-monitor-state').binding_digest(links)
    if 'riskTriage' in report and report['riskTriage'].get('checksComplete') is not True:
        raise ValueError('Incomplete triage cannot change independent risk Issues')
    additive=report.get('publicationMode')=='additive'
    validate_report(report,additive=additive)
    if additive and refresh_format:raise ValueError('Partial scans cannot rewrite historical formatting')
    selected={**report,'findings':[f for f in report['findings'] if not additive or f.get('queryComplete') is True]}
    desired = risks(selected)
    # Never infer permission to create/reopen from absence in the aggregate.
    confirmed = {r['key']:r['confirmation'] for r in report.get('riskTriage',{}).get('rows',[])
                 if r.get('issueAction')=='confirmed' and not additive}
    for key, evidence in confirmed.items():
        desired[key]['impact']=evidence
    excluded_keys={digest([row['finding'][k] for k in ['id','component','scope']])
                   for row in report.get('applicabilityReviews',[])}
    metadata = api.request('')
    if metadata.get('private') is not True:
        if metadata.get('private') is not False or not allow_public:
            raise ValueError('Public risk Issues require explicit --allow-public approval')
    if apply:
        env = os.environ if environ is None else environ
        if env.get('GITHUB_ACTIONS')!='true' or env.get('GITHUB_EVENT_NAME') not in ['schedule','workflow_dispatch'] or env.get('GITHUB_REF')!='refs/heads/'+metadata['default_branch']:
            raise ValueError('Issue writes require a default-branch scheduled/manual Actions run')
    inventory=api.pages('issues?state=all&creator=github-actions%5Bbot%5D')
    aggregate=triage.require_saved(report,api,root,projection=projection,inventory=inventory,current=checkpoint)
    scoped={triage.key(r):r['number'] for r in policy.get('reviewedTransfers',[])}
    dynamic={k:b['number'] for k,b in links.items()
             if k in candidate_rows and candidate_rows[k].get('originalIssue') is not None}
    targets=(scoped.keys() | dynamic.keys()) & {k for k,r in candidate_rows.items() if r.get('originalIssue')}
    if targets and (additive or aggregate!=triage.AGGREGATE_ISSUE or report.get('vendorNotices',{}).get('checksComplete') is not True):
        raise ValueError('Reviewed transfers require a complete scan and the original aggregate')
    managed = {}
    snapshots = {}
    project=load('security-project-applicability')
    sparkle=load('security-sparkle-applicability')
    for issue in inventory:
        match = MARKER.match(issue.get('body') or '')
        if 'pull_request' in issue or issue.get('user',{}).get('login')!=BOT or not match: continue
        # Withdrawn/cancelled decisions remain historical. A renewed advisory
        # gets a new record; ordinary completed fixes retain reopen semantics.
        if issue['state']=='closed' and issue.get('state_reason')=='not_planned':
            try:
                snap=fmt.parse_issue(issue)
                if not (triage.owned_transfer(snap) or project.owned_resolution(snap)
                        or sparkle.owned_resolution(snap,issue['number'])):
                    continue
                snapshots[match[1]]=snap
            except (ValueError,KeyError,TypeError):
                continue
        if match[1] in managed: raise ValueError('Duplicate managed Issues require review')
        managed[match[1]] = issue
    # A manual hold prevents this transition without abandoning other alerts.
    holds=set()
    for key,binding in links.items():
        issue=managed.get(key)
        if not issue or issue['number']!=binding['number']:
            raise ValueError('Missing or ambiguous bound Issue')
        if binding['snapshot']!=issue_fingerprint(issue):
            # A partial write may have completed before its receipt was saved.
            prior=snapshots.get(key) or fmt.parse_issue(issue)
            if (key in dynamic and issue['state']=='closed' and triage.owned_transfer(prior)
                    and prior['candidateTransfer']['aggregateIssue']==aggregate
                    and prior['candidateTransfer'].get('previousSnapshot')==binding['snapshot']):
                links[key]={**binding,'snapshot':issue_fingerprint(issue)}
            elif (tracking and not additive and triage.complete(report)
                  and not report.get('stalePreviousScan') and issue['state']=='closed'
                  and issue.get('state_reason')=='completed' and 'manualClosure' not in binding):
                links[key]=manual_completion(report,api,metadata,issue,key,binding,prior)
                dynamic.pop(key,None)
                targets.discard(key)
            elif issue['state']=='open' and triage.key(prior['finding'])==key:
                holds.add(key)
            else:
                raise ValueError('Bound Issue changed outside the verified monitor')
    for key in targets:
        issue=managed.get(key)
        expected=scoped.get(key,dynamic.get(key))
        if (issue is None or issue['number']!=expected or candidate_rows[key].get('originalIssue')!=expected):
            raise ValueError('Original transfer Issue missing or mismatched')
        old=snapshots.get(key) or fmt.parse_issue(issue)
        snapshots[key]=old
        if key in holds:
            continue
        if (triage.key(old['finding'])!=key or old['finding'].get('impact',{}).get('status') in
                ('affected','applicable','suspected-applicable','unresolved-critical')
                or (issue['state']!='open' and not triage.owned_transfer(old))
                or (triage.owned_transfer(old) and old['candidateTransfer']['aggregateIssue']!=aggregate)):
            raise ValueError('Original transfer evidence requires review')
    # Prepare every write first: a malformed record or enrichment failure must not
    # partially migrate/close Issues. Unknown legacy additions are explicitly skipped.
    actions=[];operations=[];pending_transfers=[]
    for key,issue in managed.items():
        if key not in desired and issue['state']=='closed' and not refresh_format:continue
        try: old=snapshots.get(key) or fmt.parse_issue(issue)
        except (ValueError,KeyError,TypeError) as error:
            actions.append({'action':'needs-review','number':issue['number'],'reason':'Unrecognized Issue format; preserved'})
            continue
        if digest([old['finding'][k] for k in ['id','component','scope']]) != key:
            raise ValueError('Issue snapshot identity differs from its marker')
        f=desired.pop(key,None)
        if key in holds:
            actions.append({'action':'needs-review','number':issue['number'],'reason':'Original Issue was edited manually'})
            continue
        if triage.owned_transfer(old) and additive:
            continue  # A failed scan cannot undo a saved transfer or declare a fix.
        if (issue['state']=='closed' and key in links and links[key].get('manualClosure')
                and key not in confirmed):
            continue
        if f is not None and issue['state']=='closed' and key not in confirmed:
            # Includes operator completions, transferred candidates, and lost
            # applicability proofs. No write unless current use is verified.
            continue
        if f is not None and key in candidate_rows:
            row=candidate_rows[key]
            if row.get('originalIssue')!=issue['number']:
                if issue['state']=='open':
                    actions.append({'action':'needs-review','number':issue['number'],
                                    'reason':'No verified original Issue binding for automatic transfer'})
                continue
            if (triage.owned_transfer(old) and issue['state']=='closed'
                    and old['candidateTransfer']['aggregateIssue']==aggregate):
                continue  # Updated observations live in the aggregate, not repeat closure comments.
            transfer={'kind':'candidate-monitoring','key':key,'aggregateIssue':aggregate,
                      'checkedAt':report['checkedAt']}
            if key in targets:
                if key in dynamic:
                    transfer['previousSnapshot']=links[key]['snapshot']
                else:
                    pending_transfers.append(row)
                # The previous snapshot can include historical versions from
                # other environments. Keep those out of the live finding.
                transfer['previousFinding']=old['finding']
            title,body=fmt.render(key,f,report,resolutions=old['resolutions'],candidate=transfer)
            marker=key if key not in dynamic else digest([key,links[key]['snapshot']])
            label='候選監測（優先待審，保留原發布檢查）' if row.get('issueAction')=='review' else '候選監測'
            comment=('<!-- myterm-candidate-transfer:'+marker+' -->\n'
                     '版本命中已保存並讀回 #'+str(aggregate)+'，轉入'+label+'。尚未確認實際影響。'
                     '此次關閉獨立修補 Issue 不代表套件已修補或已確認不適用。原始命中與歷史保留，'
                     '後續有具體專案影響證據時重開原 Issue。')
            comment+=verification_links(report,os.environ if environ is None else environ)
            operations.append((issue,{'title':title,'body':body,'state':'closed','state_reason':'not_planned'},comment))
            actions.append({'action':'transfer-candidate','number':issue['number'],'key':key,'aggregateIssue':aggregate})
            continue
        if f is None and triage.owned_transfer(old):
            continue  # Candidate absence is not a proven repair; the aggregate retains it.
        if f is not None:
            if additive:
                previous=old['finding']
                f['version']=', '.join(sorted({v.strip() for row in (f,previous) for v in row['version'].split(',')}))
                levels={'unknown':6,'critical':5,'high':4,'moderate':3,'medium':3,'low':2,'info':1}
                f['severity']=max((f['severity'],previous['severity']),key=lambda x:levels.get(x,6))
                if previous['status']=='needs-review':f['status']='needs-review'
                f['acceptedRisk']=False
            if old['finding'].get('environmentObservations') and (key not in links or additive):
                f['environmentObservations']=merge_observations(
                    f.get('environmentObservations',[]),old['finding']['environmentObservations'])
                normalize_observations(f)
            sparkle=load('security-sparkle-applicability')
            if key not in confirmed and sparkle.target(f):
                row=next((r for r in report.get('sparkleApplicability',{}).get('outcomes',[])
                          if r['id']==f['id'] and r['scope']==f['scope'] and r['status']=='needs-review'),None)
                if row:f['impact']={'status':'needs-review','reason':row['reason']}
            changed=fmt.semantic(old['finding'])!=fmt.semantic(f) or issue['state']!='open'
            current_report=report if changed else {'checkedAt':old['checkedAt']}
            title,body=render(key,f,current_report)
            if body==issue['body'] and title==issue['title'] and issue['state']=='open':continue
            action='update' if changed else 'format'
            comment=None
            if changed:
                change_marker='<!-- myterm-security-change:'+digest([issue['body'],fmt.semantic(f)])+' -->'
                note='已確認正常使用受影響，重新開啟原單。\n' if issue['state']=='closed' else ''
                comment=change_marker+'\n'+note+'前次風險紀錄：\n\n'+issue['body']
            operations.append((issue,{'title':title,'body':body,'state':'open'},comment))
        else:
            f=old['finding']
            sparkle=load('security-sparkle-applicability')
            if sparkle.target(f):
                # A newly verified release has its own authenticated finding.
                # Do not treat disappearance of an older tag as a package fix.
                fresh=[r['finding'] for r in report.get('sparkleApplicabilityReviews',[])
                       if digest([r['finding'][k] for k in ['id','component','scope']])==key]
                if len(fresh)==1:f=fresh[0]
            proof=load('security-project-applicability').previous_decision(report,f)
            if proof is None and issue['number']==sparkle.issue_number(f):
                proof=sparkle.previous_decision(report,f)
            picomatch=load('security-picomatch-applicability')
            if picomatch.target(f) and issue['number']!=220:proof=None
            withdrawn=picomatch.previous_withdrawal(report,f) if issue['number']==220 else None
            if withdrawn is not None and not additive:
                evidence=withdrawn['evidence']['withdrawal']
                review={'kind':'official-withdrawal','decision':withdrawn['decision'],
                        'proofSHA256':load('security-project-applicability').digest(withdrawn),
                        'reason':withdrawn['reason'],'withdrawnAt':evidence['withdrawnAt'],
                        'checkedAt':report['checkedAt']}
                previous=old.get('withdrawalReview')
                if previous and all(previous.get(k)==v for k,v in review.items() if k!='checkedAt'):
                    continue
                title,body=render(key,f,{'checkedAt':old['checkedAt']},resolutions=old['resolutions'],withdrawal=review)
                # A successful monitor/health receipt must precede maintainer
                # closure. This write deliberately never changes Issue state.
                operations.append((issue,{'title':title,'body':body},None))
                actions.append({'action':'record-withdrawal','number':issue['number'],'key':key})
                continue
            if proof is not None and not additive:
                if issue['state']=='closed' and (load('security-project-applicability').owned_resolution(old)
                        or sparkle.owned_resolution(old,issue['number'])):
                    continue  # Identical applicable evidence never creates repeat notifications.
                resolution={'decision':proof['decision'],'proofSHA256':load('security-project-applicability').digest(proof),
                            'reason':proof['reason'],'checkedAt':report['checkedAt']}
                title,body=render(key,f,{'checkedAt':old['checkedAt']},resolutions=old['resolutions'],applicability=resolution)
                comment=('<!-- myterm-project-inapplicable:'+digest([f['id'],resolution['proofSHA256']])+' -->\n'
                         '已核對本次環境／工具與官方公告：'+proof['reason']+'\n\n'
                         '以不適用結案，保留原始命中及歷史；未將套件標示為已修補。來源、平台或公告變動後會重新核對。')
                comment+=verification_links(report,os.environ if environ is None else environ)
                if sparkle.target(f) and fmt.semantic(old['finding'])!=fmt.semantic(f):
                    comment+='\n\n前次範圍紀錄（不是本次成品證據）：\n\n'+issue['body']
                operations.append((issue,{'title':title,'body':body,'state':'closed','state_reason':'not_planned'},comment))
                actions.append({'action':'close-not-applicable','number':issue['number'],'key':key})
                continue
            if sparkle.target(f) or picomatch.target(f):
                actions.append({'action':'preserve','number':issue['number'],
                                'reason':'Absence is not an applicability proof or package fix'})
                continue
            if key in excluded_keys:
                # A precise subset decision is not a package upgrade. Preserve
                # prior Issues for same-scope/main verification and maintenance.
                actions.append({'action':'preserve','number':issue['number'],
                                'reason':'Exact subset decision requires final main/scope review; not a version fix'})
                continue
            if additive:
                if issue['state']=='open':actions.append({'action':'preserve','number':issue['number'],'reason':'Partial scan cannot resolve existing risk'})
                continue
            observations=f.get('environmentObservations',[])
            if key in links and issue['state']=='open' and not triage.can_return(report,links[key],set(),root):
                actions.append({'action':'needs-review','number':issue['number'],
                                'reason':'Incomplete evidence for all original paths'})
                continue
            if issue['state']=='open' and observations and (report.get('toolchainCoverage',{}).get('checksComplete') is not True or any(
                    o['environment']!=report.get('observedEnvironment') or o['origin'] not in report.get('observedOrigins',[])
                    for o in observations)):
                actions.append({'action':'needs-review','number':issue['number'],
                                'reason':'Previous environment or tool origin lacks matching current coverage'})
                continue
            if issue['state']=='open' and observations:
                origins=report.get('originCoverage',{})
                if (any(origins.get(o['origin'],{}).get('closureEligible') is not True for o in observations)
                        and not load('security-openssl-supplier').covers_previous(report, f)):
                    actions.append({'action':'preserve','number':issue['number'],'reason':'Origin lacks explicit closure eligibility'})
                    continue
            if enrich:f=enrich({**f,'observedAt':old['checkedAt']})
            historical={'schemaVersion':1,'scanStatus':'complete','errors':[],'releaseTag':report['releaseTag'],
                        'checkedAt':report['checkedAt'],'findings':[f]}
            validate_report(historical)
            resolved=issue['state']=='open'
            resolutions=old['resolutions']+([report['checkedAt']] if resolved else [])
            title,body=render(key,f,{'checkedAt':old['checkedAt']},resolutions=resolutions)
            # A closed record without a known resolution time is never assigned one.
            change={'title':title,'body':body}
            if resolved:change.update(state='closed',state_reason='completed')
            if body==issue['body'] and title==issue['title'] and not resolved:continue
            action='resolve' if resolved else 'format'
            comment=None
            if resolved and load('security-openssl-supplier').covers_previous(report, f):
                review=next(r for r in report['supplierFixReviews'] if r['finding']['id']==f['id'])
                proof=review['evidence']['package']
                comment=('<!-- myterm-supplier-fix:'+digest([f['id'],proof['packageSHA256']])+' -->\n'
                    '已核對本次 CI 兩個專案 Python 環境實際載入的 OpenSSL 內容，與官方供應商封裝一致；'
                    '官方封裝內的安全修補紀錄確認此公告已修補。上游版本命中保留，並非用途豁免或降低嚴重度。\n\n'
                    '官方修補版本：`'+review['fixedVersion']+'`；[官方封裝]('+proof['url']+')。'
                    '套件 SHA-256：`'+proof['packageSHA256']+'`。其他環境或元件不沿用此結果；後續來源或公告變動會重新核對。')
            operations.append((issue,change,comment))
        actions.append({'action':action,'number':issue['number'],'key':key})
    for key,f in desired.items():
        if key in managed:continue  # An unrecognized managed record must not be duplicated.
        if key not in confirmed:continue
        title,body=render(key,f,report)
        action={'action':'create','key':key,'title':title};actions.append(action)
        operations.append((None,{'title':title,'body':body},action))
    if apply:
        if pending_transfers:
            triage.verify_transfers(pending_transfers,root,load('security-audit').gh)
        index=binding_index(report,triage,policy) if tracking and operations else None
        linked_numbers={b['number'] for b in links.values()}
        reviewed_numbers=set(scoped.values())-linked_numbers
        for issue,change,comment in operations:
            if issue is None:
                comment['number']=api.request('issues','POST',change)['number']
                if tracking and not additive:
                    created=api.request(f"issues/{comment['number']}")
                    if (created['number']!=comment['number'] or created.get('user',{}).get('login')!=BOT
                            or 'pull_request' in created or created.get('state')!='open'
                            or any(created.get(k)!=v for k,v in change.items())):
                        raise ValueError('Created Issue readback differs')
                    record_binding(report,created,links,triage,policy,index)
                continue
            if issue['number'] in linked_numbers and change.get('state')=='closed':
                comments=api.pages(f"issues/{issue['number']}/comments")
                current=api.request(f"issues/{issue['number']}")
                if (current.get('user',{}).get('login')!=BOT or 'pull_request' in current
                        or issue_fingerprint(current)!=issue_fingerprint(issue)):
                    raise ValueError('Bound Issue changed before closure')
                if human_intervention(current,api,comments):
                    for action in actions:
                        if action.get('number')==issue['number']:
                            action.update(action='needs-review',reason='Manual intervention on the original Issue')
                    continue
            else:
                comments=None
            if comment:
                change_marker=comment.split('\n',1)[0]
                if comments is None:
                    comments=api.pages(f"issues/{issue['number']}/comments")
                if issue['number'] in reviewed_numbers and change.get('state_reason')=='not_planned':
                    current=api.request(f"issues/{issue['number']}")
                    if (current.get('user',{}).get('login')!=BOT or 'pull_request' in current
                            or any(current.get(k)!=issue[k] for k in ('number','body','title','state'))):
                        raise ValueError('Original Issue changed during transfer')
                if not any(c.get('user',{}).get('login')==BOT and change_marker in (c.get('body') or '') for c in comments):
                    api.request(f"issues/{issue['number']}/comments",'POST',{'body':comment})
            api.request(f"issues/{issue['number']}",'PATCH',change)
            prior=fmt.parse_issue(issue)
            bound_key=triage.key(prior['finding'])
            if (bound_key in links or 'myterm-candidate-transfer:' in (comment or '') or triage.owned_transfer(prior)
                    or sparkle.target(prior['finding'])
                    or load('security-picomatch-applicability').target(prior['finding'])):
                stored=api.request(f"issues/{issue['number']}")
                if (any(stored.get(k)!=v for k,v in change.items())
                        or stored.get('user',{}).get('login')!=BOT):
                    raise ValueError('Candidate Issue transition readback differs')
                if bound_key in links:
                    if stored.get('number')!=issue['number'] or 'pull_request' in stored:
                        raise ValueError('Wrong original Issue readback')
                    if stored['state']=='closed' and not triage.owned_transfer(fmt.parse_issue(stored)):
                        del links[bound_key]
                    else:
                        record_binding(report,stored,links,triage,policy,index)
    if bindings_out is not None:
        bindings_out.update(links)
    return actions


def main():
    p=argparse.ArgumentParser();p.add_argument('--report',type=Path,required=True);p.add_argument('--apply',action='store_true')
    p.add_argument('--allow-public',action='store_true',help='Allow reviewed public-advisory metadata in public Issues')
    p.add_argument('--refresh-format',action='store_true',help='Refresh managed historical records without changing their state')
    p.add_argument('--reopen-applicability-only','--reopen-sparkle-only',dest='reopen_applicability_only',
                   action='store_true',help='On failed notice publication report applicability drift only; never report full success')
    args=p.parse_args()
    repo=os.environ.get('GITHUB_REPOSITORY','')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repo): raise ValueError('GITHUB_REPOSITORY is required')
    report=json.loads(args.report.read_text())
    if 'toolchainCoverage' in report:
        actual=load('security-source-review').source_check()
        if args.apply and actual.get('publicationAuthorized') is not True:
            raise ValueError('Only verified default-branch monitoring may publish')
        if actual['policySHA256']!=report.get('sourceReview',{}).get('policySHA256'):
            raise ValueError('Publication source policy differs from scan')
        if actual['checkoutCommit']!=report.get('sourceReview',{}).get('checkoutCommit'):
            raise ValueError('Publication checkout differs from scan')
    if report.get('errors') or report.get('toolchainCoverage',{}).get('checksComplete',True) is not True:
        report['publicationMode']='additive'
    reopened,changed=check_sparkle_for_publication(report,GitHub(repo),apply=args.apply,allow_public=args.allow_public)
    pico_reopened,pico_changed=check_picomatch_for_publication(report,GitHub(repo),apply=args.apply,allow_public=args.allow_public)
    reopened+=pico_reopened;changed=changed or pico_changed
    if reopened or changed or args.reopen_applicability_only:
        result={'applied':args.apply,'complete':False,'changes':reopened,
                'reportSHA256':hashlib.sha256(args.report.read_bytes()).hexdigest()}
        args.report.with_name('security-issues-result.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    if changed:raise ValueError('Applicability evidence changed after scan; review required, rescan before publication')
    if args.reopen_applicability_only:
        raise ValueError('Notice publication failed; applicability review only')
    if args.apply and (report.get('trackingVersion')!=1 or not report.get('riskTriage')):
        raise ValueError('Verified impact decisions required before Issue publication')
    current = proof = None
    if args.apply:
        triage=load('security-risk-triage')
        current, proof=load('security-monitor-state').readback(
            args.report,report,GitHub(repo),os.environ,triage.digest(triage.candidate_payload(report)))
        status=json.loads(args.report.with_name('security-monitor-status-result.json').read_bytes())
        if (status.get('checkpoint') != proof or status.get('applied') is not True
                or status.get('number') != 183 or status.get('reportSHA256') != current['reportSHA256']
                or any(status.get(k) != current[k] for k in ('runId','runAttempt'))
                or status.get('candidateDigest') != current['status']['candidateDigest']):
            raise ValueError('Monitor summary readback receipt mismatch')
    audit=load('security-audit');context=load('security-risk-context');cache={}
    load('security-pip-applicability').revalidate(report,Path(__file__).resolve().parents[1],audit.gh)
    load('security-openssl-supplier').revalidate(report,Path(__file__).resolve().parents[1])
    load('security-project-applicability').revalidate(report,Path(__file__).resolve().parents[1])
    load('security-supplier-notices').revalidate(report,Path(__file__).resolve().parents[1])
    enrich=lambda finding:context.enrich(finding,audit.gh,audit.affected,historical=True,cache=cache)
    bindings={}
    actions=reopened+synchronize(report,GitHub(repo),args.apply,allow_public=args.allow_public,
                                refresh_format=args.refresh_format,enrich=enrich,bindings_out=bindings,checkpoint=current)
    result={'applied':args.apply,'riskCount':len(report['findings']),'changes':actions,
            'reportSHA256':hashlib.sha256(args.report.read_bytes()).hexdigest()}
    if proof:
        result['checkpoint']=proof
    if report.get('trackingVersion')==1 and args.apply:
        result.update(runId=int(os.environ['GITHUB_RUN_ID']),runAttempt=int(os.environ['GITHUB_RUN_ATTEMPT']),
                      issueBindings=bindings)
    if 'riskTriage' in report:
        triage=load('security-risk-triage')
        result['candidateDigest']=triage.digest(triage.candidate_payload(report))
        result['triageCounts']=report['riskTriage']['counts']
    args.report.with_name('security-issues-result.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    summary=os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary,'a') as output:
            output.write(f"\n## 風險 Issue 追蹤完成\n本次 {len(report['findings'])} 項風險；建立／更新／解除 {len(actions)} 筆紀錄。沒有變化的紀錄不重複寫入。\n")
            for action in actions:
                if action.get('number'):
                    reason=' · '+safe(action['reason']) if action.get('reason') else ''
                    output.write(f"- {action['action']} https://github.com/{repo}/issues/{action['number']}{reason}\n")
    print(json.dumps(result,ensure_ascii=False))

if __name__=='__main__':
    try: main()
    except Exception as error:
        print('Risk Issue tracking failed: '+str(error),file=sys.stderr)
        sys.exit(1)
