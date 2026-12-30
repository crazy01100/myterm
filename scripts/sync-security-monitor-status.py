#!/usr/bin/env python3
"""Track coverage/official-notice review separately from vulnerability Issues."""
import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import urllib.parse

ROOT=Path(__file__).resolve().parents[1]


def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/f'{name}.py')
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


monitor_state = load('security-monitor-state')
maintenance = load('security-python-maintenance')
triage = load('security-risk-triage')
fmt = load('security-issue-format')
MARKER = monitor_state.ISSUE_MARKER
OFFICIAL = {**load('security-vendor-notices').SOURCES, **load('security-supplier-notices').NOTICE_SOURCES}


def notice_url(row):
    allowed=OFFICIAL
    source=row.get('source');parts=urllib.parse.urlsplit(row.get('url',''))
    if (source not in allowed or parts.scheme!='https' or parts.hostname!=allowed[source][1] or
            parts.port not in (None,443) or parts.username or parts.password or
            any(x in row['url'] for x in ('\n','\r',' ',')','('))):
        raise ValueError('Unreviewed official notice URL')
    if not all(re.fullmatch('[a-f0-9]{64}',row.get(k,'')) for k in ('id','contentSHA256')):
        raise ValueError('Missing official notice identity')
    if source in ('firebase-releases','cryptography-releases'):
        prefix='/firebase/firebase-tools/releases/tag/' if source=='firebase-releases' else '/pyca/cryptography/releases/tag/'
        if not parts.path.startswith(prefix):raise ValueError('Official release notice belongs to another repository')
    if source=='jdk-security' and parts.path!='/groups/vulnerability/advisories/':
        raise ValueError('Unexpected JDK notice path')
    if source=='firestore-releases' and parts.path!='/firestore/docs/release-notes':
        raise ValueError('Unexpected Firestore notice path')


def checked_maintenance(report, root):
    item = maintenance.from_report(report, root)
    if item != report.get('pythonMaintenance'):
        raise ValueError('Python maintenance evidence changed')
    return item


def snapshot(report,root=ROOT,*,projection=None):
    review=report.get('sourceReview',{})
    if (review.get('sourceVerified') is not True or review.get('grantsRiskException') is not False or
            not re.fullmatch('[a-f0-9]{64}',review.get('policySHA256',''))):
        raise ValueError('Approved source policy required for monitor status publication')
    stamp=dt.datetime.fromisoformat(report['checkedAt'])
    if stamp.tzinfo is None or not 0<=(dt.datetime.now(dt.timezone.utc)-stamp).total_seconds()<=1800:
        raise ValueError('Stale monitor status report')
    notices=report.get('vendorNotices',{}).get('changes',[])
    if len(notices)>2000:raise ValueError('Too many notices')
    for row in notices:notice_url(row)
    notices=sorted(notices,key=lambda n:(n['source'],n['id']))
    gaps=report.get('coverageGaps',[])
    if not isinstance(gaps,list) or len(gaps)>200:raise ValueError('Invalid coverage gaps')
    baselines=[]
    allowed=OFFICIAL
    for row in report.get('vendorNotices',{}).get('sources',[]):
        if row.get('reviewState')=='reviewed' and row.get('historyGap') is False:continue
        if (row.get('id') not in allowed or type(row.get('observedItems')) is not int or
                not 0<row['observedItems']<=2000 or
                not re.fullmatch('[a-f0-9]{64}',row.get('observedDigest',''))):
            raise ValueError('Invalid initial notice review evidence')
        baselines.append({k:row[k] for k in ('id','observedItems','observedDigest','reviewState','historyGap')})
    result={'checkedAt':report['checkedAt'],'notices':notices,'gaps':gaps,
            'baselineReviews':baselines,
            'operationalErrorCount':len(report.get('errors',[])),
            'checksComplete':report.get('scanStatus')=='complete' and report.get('toolchainCoverage',{}).get('checksComplete') is True}
    if 'pythonMaintenance' in report:
        result['pythonMaintenance'] = checked_maintenance(report, root)
    if 'riskTriage' in report:
        _, rows = projection if projection is not None else triage.publication(report,root)
        result['candidateDigest']=triage.digest(rows)
        result['candidates']=[{**r,'observationHistory':[r['finding']]} for r in rows]
        result['triagePolicySHA256']=report['riskTriage']['policySHA256']
        result['candidateKeys']=[r['key'] for r in result['candidates']]
    return result


def render(state):
    safe=fmt.safe
    body='- **最後內容異動** '+fmt.display_time(state['checkedAt'])+' · [最新檢查](https://github.com/crazy01100/myterm/actions/workflows/security-checks.yml)\n'
    body+='- **待確認覆蓋項目**：'+str(len(state['gaps']))+'\n'
    body+='- **未完成檢查**：'+str(state['operationalErrorCount'])+'\n'
    for row in state['gaps'][:50]:
        body+='- '+safe(row['collector'])+'／'+safe(row['source'])+'：'+safe(row['reason'])+'\n'
    if len(state['gaps'])>50:body+='\n其餘覆蓋項目見對應監測報告。\n'
    for row in state.get('baselineReviews',[]):
        url={**load('security-vendor-notices').SOURCES,**load('security-supplier-notices').NOTICE_SOURCES}[row['id']][0]
        body+='\n- **公告來源待審閱**：['+safe(row['id'])+']('+url+')，本次觀測 '+str(row['observedItems'])+' 筆；初始審閱或歷史連續性尚未完成。\n'
    if state.get('pythonMaintenance'):
        body += maintenance.section(state['pythonMaintenance'])
    if state['notices']:
        body+='\n## 官方公告待確認\n'
        for row in state['notices'][:50]:body+='- ['+safe(row['title'])+']('+row['url']+')\n'
        if len(state['notices'])>50:body+='\n其餘公告見對應監測報告。\n'
    if state.get('reviewedNotices'):
        body+='\n## 已審公告紀錄\n'
        for archived in state['reviewedNotices']:
            n=archived['notice']
            notice_url(n)
            pr=archived['reviewPR']
            if type(pr) is not int or pr<1:raise ValueError('Invalid notice review')
            body+=f"- [{safe(n['title'])}]({n['url']}) · [#{pr}](https://github.com/crazy01100/myterm/pull/{pr})\n"
    if state.get('candidates'):
        active=set(state.get('candidateKeys',[]))
        rows=state['candidates']
        body+='\n## 候選監測（保留原始命中，尚未確認適用）\n'
        for current,urgent,heading in [(True,True,'優先待審'),(True,False,'本輪候選'),(False,False,'歷史紀錄')]:
            group=[r for r in rows if (r['key'] in active)==current
                   and (not current or (r.get('priority')=='urgent')==urgent)]
            if not group:continue
            body+=f"\n### {heading}（{len(group)}）\n"
            if not current:body+='本輪未列為候選，請依完整報告與原單判斷處置。\n'
            for row in group:
                f=row['finding']
                ref=(' · 原 Issue #'+str(row['originalIssue'])) if row.get('originalIssue') else ''
                body+=f"- [{safe(f['id'])}]({f['url']}) {safe(f['component'])} {safe(f['version'])} · {safe(f['scope'])} · {safe(f['severity'])}{ref}\n"
                effect={'warn':'提醒','block':'阻擋','existing-policy':'沿用原安全門檻'}.get(row.get('releaseEffect'),'待核對')
                if row.get('issueAction')=='review' and row.get('releaseEffect')=='existing-policy':
                    effect='待審，未解除發布限制'
                detail=safe(row['reason'])
                if current:
                    rating=row.get('officialRating')
                    if rating:
                        detail+=f" · {safe(rating['id'])} {safe(rating['severity'])} {rating['score']}"
                    if f.get('fixedVersion'):detail+=' · 修補線 '+safe(f['fixedVersion'])
                    detail+=' · '+effect+' · '+safe(row.get('nextCheck','追蹤用途'))
                body+='  '+detail+'\n'
        body+='\n完整觀測、歷史版本與來源環境保存在本頁狀態及監測報告；新適用證據出現時重開原 Issue。\n'
    return monitor_state.issue_body(state, body)


def matching_transition(notice, reviewed, report, policy):
    """Only a reviewed change in evidence format can retire an exact old record."""
    vendor=report.get('vendorNotices',{})
    sources=[s for s in vendor.get('sources',[]) if s.get('id')==notice['source']]
    if (not triage.complete(report) or vendor.get('checksComplete') is not True
            or vendor.get('errors') or len(sources)!=1 or sources[0].get('historyGap') is not False
            or sources[0].get('reviewState')!='reviewed'
            or any(n['id']==notice['id'] or n['url']==notice['url'] for n in vendor.get('changes',[]))
            or any(n['id']==notice['id'] for n in policy.get('preannouncements',[]))):
        return None
    # A reviewed cursor alone cannot prove the old item is still in the feed.
    # Compare the actual complete source with the reviewed (ID, digest) set.
    expected=sorted((key,value) for source,key,value in reviewed if source==notice['source'])
    if (sources[0].get('observedItems')!=len(expected)
            or sources[0].get('observedDigest')!=hashlib.sha256(json.dumps(expected).encode()).hexdigest()):
        return None
    for rule in policy.get('noticeTransitions',[]):
        if (all(notice.get(k)==v for k,v in rule['previous'].items())
                and (notice['source'],notice['id'],rule['reviewedContentSHA256']) in reviewed):
            return rule['reviewPR']
    return None


def delta(old,state):
    """Report meaningful differences, not observation times or policy digests."""
    def active(s):
        keys=set(s.get('candidateKeys',[]))
        return {r['key']:r for r in s.get('candidates',[]) if r['key'] in keys}
    before,after=active(old),active(state)
    reminder = maintenance.change(old.get('pythonMaintenance'), state.get('pythonMaintenance'))
    lines = [reminder] if reminder else []
    for key in sorted(before.keys() | after.keys()):
        prior,row=before.get(key),after.get(key)
        def content(item):
            if item is None:return None
            return tuple(item.get(k) for k in ('originalIssue','finding','reason','releaseEffect','priority','officialRating','issueAction'))
        if content(prior)==content(row):continue
        ref=row or prior
        label=('離開候選，請核對原單' if not row else '轉入候選' if row.get('originalIssue') and not (prior or {}).get('originalIssue')
               else '新增候選' if not prior else '觀測變更')
        f=ref['finding']
        issue=' #'+str(ref['originalIssue']) if ref.get('originalIssue') else ''
        if row and row.get('priority')=='urgent':
            label='優先待審 · '+label
        lines.append(f"{label}{issue} · {f['id']} · {f['scope']} · {f['severity']}")
    for field,label in [('notices','待審公告'),('baselineReviews','公告來源'),('gaps','覆蓋缺口'),('operationalErrorCount','檢查錯誤')]:
        if old.get(field)!=state.get(field):
            item=state[field]
            lines.append(f"{label}異動，目前 {item if isinstance(item,int) else len(item)} 筆")
    return lines


def display_summary(status, rows, report):
    """Keep public text bounded independently of candidate count and history."""
    review = [r for r in rows if r['issueAction'] == 'review']
    other = [r for r in rows if r['issueAction'] != 'review' and r.get('priority') == 'urgent']
    counts = report['riskTriage']['counts']
    lines = [
        '## 安全監測摘要',
        f"獨立追蹤 **{counts['individual']}** · 候選監測 **{len(rows)-len(review)}** · "
        f"待審 **{len(review)}** · 檢查錯誤 **{status['operationalErrorCount']}**",
        f"公告待確認 **{len(status['notices'])}** · 來源待審 **{len(status['baselineReviews'])}** · "
        f"覆蓋缺口 **{len(status['gaps'])}**",
        '[完整監測報告與歷次執行](https://github.com/crazy01100/myterm/actions/workflows/security-checks.yml)',
    ]
    def label(value):
        return fmt.safe(' '.join(str(value).split()))[:140]

    def section(title, items, describe, limit):
        if not items:
            return
        lines.append(f'### {title}（{len(items)}）')
        lines.extend('- '+describe(item) for item in items[:limit])
        if len(items) > limit:
            lines.append(f'另有 {len(items)-limit} 筆，請查看完整監測報告。')

    def describe(row):
        f = row['finding']
        ref = ' · 原單 #'+str(row['originalIssue']) if row.get('originalIssue') else ''
        scope = fmt.SCOPES.get(f['scope'],f['scope'])
        level = fmt.LEVELS.get(f['severity'],f['severity'])
        return label(f"{f['id']} · {f['component']} · {scope} · {level}")+ref

    section('需要審閱', review, describe, 16)
    section('其他優先候選', other, describe, 6)
    section('待審公告', status['notices'], lambda n: label(n['title']), 8)
    section('公告來源', status['baselineReviews'], lambda n: label(n['id']), 5)
    section('覆蓋缺口', status['gaps'], lambda n: label(n['reason']), 5)
    if status.get('pythonMaintenance'):
        lines.append(maintenance.section(status['pythonMaintenance']))
    return monitor_state.issue_body(monitor_state.summary_marker(status), '\n'.join(lines)+'\n')


def active_state(report, status):
    rows = triage.candidate_payload(report)
    if triage.digest(rows) != status['candidateDigest']:
        raise ValueError('Prior candidate evidence differs from restored state')
    return {**status, 'candidates': rows, 'candidateKeys': [r['key'] for r in rows]}


def previous_state(issue, previous):
    if not issue or issue['number'] != triage.AGGREGATE_ISSUE:
        raise ValueError('Original monitor aggregate required')
    old = monitor_state.read_state(issue['body'])
    current = (previous or {}).get('verifiedMonitorState')
    if current is not None:
        restored = active_state(previous, current['status'])
        restored['verifiedSummary'] = current['summary']
        return restored
    if 'summaryVersion' in old:
        # A prior run may have updated #183 and then failed before a receipt.
        # Rebuild from successful evidence only. Never trust the partial writer.
        if not previous or 'verifiedIssueBindings' not in previous:
            raise ValueError('No verified state for summary recovery')
        rows = triage.candidate_payload(previous)
        return active_state(previous, dict(candidateDigest=triage.digest(rows),
                            notices=previous.get('vendorNotices',{}).get('changes',[])))
    if render(old) != issue['body']:
        raise ValueError('Verified prior state or intact legacy aggregate required')
    # A failed collector may have recorded an outage in the old Issue. Only
    # the verified successful scan can authenticate its active candidates.
    if old.get('candidateKeys'):
        if not previous or 'verifiedIssueBindings' not in previous:
            raise ValueError('Verified pre-migration scan required')
        triage.verify_candidate_state(old, previous, triage.candidate_payload(previous))
    return old


def checkpoint(report, state, old, issue, env, report_path, prepare, api):
    """Rotate current state. The previous full history is archived once, never nested."""
    if report['riskTriage']['checksComplete'] is not True:
        raise ValueError('Incomplete scan cannot replace the last verified summary')
    identity = monitor_state.run_identity(env)
    fields = ('baselineReviews', 'notices', 'gaps', 'operationalErrorCount', 'checksComplete',
              'pythonMaintenance', 'candidateDigest', 'triagePolicySHA256')
    status = {k:state[k] for k in fields if k in state}
    summary = display_summary(status, state['candidates'], report)
    migration = 'summaryVersion' not in monitor_state.read_state(issue['body'])
    if not migration and issue['body'] not in (old.get('verifiedSummary'), summary):
        raise ValueError('Summary differs from both verified prior and fresh scan')
    if migration and 'verifiedSummary' in old:
        raise ValueError('Unexpected rollback to legacy aggregate')
    history = {'schemaVersion':1, **identity, 'changes':delta(old, state)}
    if migration:
        history['legacyBody'] = issue['body']
    else:
        active = {r['key']:r for r in state['candidates']}
        history['previousObservations'] = [r for r in old['candidates'] if active.get(r['key']) != r]
        history['resolvedNotices'] = [n for n in old['notices'] if n not in status['notices']]
        if old.get('pythonMaintenance') != status.get('pythonMaintenance'):
            history['priorMaintenance'] = old.get('pythonMaintenance')
    if state.get('reviewedNotices'):
        history['reviewedNotices'] = state['reviewedNotices']
    raw = monitor_state.encode(history)
    current = dict(schemaVersion=1, **identity, status=status, summary=summary,
                   reportSHA256=monitor_state.sha(report_path.read_bytes()),
                   historySHA256=monitor_state.sha(raw))
    monitor_state.validate_current(current, report, identity, current['reportSHA256'], status['candidateDigest'])
    if prepare:
        for name, data in ((monitor_state.CURRENT,monitor_state.encode(current)),(monitor_state.ARCHIVE,raw)):
            if len(data) > monitor_state.MAX_FILE:
                raise ValueError('Oversized monitor snapshot')
            report_path.with_name(name).write_bytes(data)
        return current, None
    stored, proof = monitor_state.readback(report_path, report, api, env, status['candidateDigest'])
    if current != stored:
        raise ValueError('Monitor inputs changed after checkpoint upload')
    return current, proof


def synchronize(report,api,*,apply=False,environ=None,root=ROOT,projection=None,
                previous=None, report_path=None, prepare=False):
    separate = report.get('monitorStateVersion') == 1
    if prepare and (not separate or apply):
        raise ValueError('Invalid checkpoint mode')

    verified=projection if projection is not None else triage.publication(report,root)
    rules=verified[0]
    state=snapshot(report,root,projection=verified);env=os.environ if environ is None else environ
    repo=api.request('')
    if apply and (env.get('GITHUB_ACTIONS')!='true' or env.get('GITHUB_EVENT_NAME') not in ('schedule','workflow_dispatch') or
                  env.get('GITHUB_REF')!='refs/heads/'+repo['default_branch']):
        raise ValueError('Monitor status writes require default-branch scheduled/manual Actions')
    managed=[i for i in api.pages('issues?state=open&creator=github-actions%5Bbot%5D') if
             i.get('state')=='open' and 'pull_request' not in i and i.get('user',{}).get('login')=='github-actions[bot]' and
             (i.get('body') or '').startswith(MARKER)]
    if len(managed)>1:raise ValueError('Duplicate monitor review Issues')
    issue=managed[0] if managed else None
    if 'pythonMaintenance' in state and (not issue or issue['number'] != triage.AGGREGATE_ISSUE):
        raise ValueError('Original monitor aggregate required for Python maintenance')
    if state.get('candidates'):
        numbers={r['number'] for r in rules['reviewedTransfers']}
        numbers.update(b['number'] for b in report.get('priorIssueBindings',{}).values())
        if (any(r.get('originalIssue') in numbers for r in state['candidates'])
                and (not issue or issue['number']!=triage.AGGREGATE_ISSUE)):
            raise ValueError('Reviewed transfers require the original monitor aggregate')
    if separate:
        if not triage.complete(report):
            raise ValueError('Incomplete scan cannot replace the last verified summary')
        old = previous_state(issue, previous)
        state['candidates'] = verified[1]
    if issue:
        if not separate:
            old=monitor_state.read_state(issue['body'])
        past = list(old.get('pythonMaintenanceHistory', []))
        previous = old.get('pythonMaintenance')
        if previous:
            if 'pythonMaintenance' not in state or not state['checksComplete']:
                state['pythonMaintenance'] = previous
            elif previous['branch'] != state['pythonMaintenance']['branch'] and previous not in past:
                past.append(previous)
        if past:
            state['pythonMaintenanceHistory'] = past
        history=list(old.get('reviewedNotices',[]))
        if 'reviewedNodeNotice' in old:
            legacy=old['reviewedNodeNotice']
            matches=[r for r in rules.get('noticeTransitions',[]) if all(legacy.get(k)==v for k,v in r['previous'].items())]
            if len(matches)!=1:raise ValueError('Missing legacy notice transition')
            history.append({'notice':legacy,'reviewPR':matches[0]['reviewPR']})
        if history:state['reviewedNotices']=history
        if old.get('candidates') and not triage.complete(report):
            # Do not turn every candidate into a historical record during an outage.
            for field in ('candidateKeys','candidateDigest','triagePolicySHA256','candidates'):
                state[field]=old[field]
        elif not separate and (old.get('candidates') or 'candidates' in state):
            current={r['key']:r for r in state.get('candidates',[])}
            for previous in old.get('candidates',[]):
                item=current.get(previous['key'])
                if item is None:
                    current[previous['key']]=previous
                else:
                    history=previous.get('observationHistory',[])+[previous['finding'],item['finding']]
                    unique={triage.digest(f):f for f in history}
                    item['observationHistory']=[unique[k] for k in sorted(unique)]
            state['candidates']=[current[k] for k in sorted(current)]
        # A notice falling out of the feed is not a resolution. Only an exact
        # explicit baseline review can remove a previously recorded notice.
        policy=json.loads((root/'Config/Security/vendor-notices.json').read_text())
        reviewed={(source,e['id'],e['contentSHA256']) for source,s in policy['sources'].items()
                  if s.get('state')=='reviewed' for e in s['entries']}
        cursor_path=root/'Config/Security/supplier-notice-cursor.json'
        if cursor_path.exists():
            cursor=json.loads(cursor_path.read_text()).get('jdkNoticeCursor','')
            if not re.fullmatch('[a-f0-9]{64}',cursor):raise ValueError('Invalid JDK notice cursor')
            url=load('security-supplier-notices').NOTICE_SOURCES['jdk-security'][0]
            reviewed.add(('jdk-security',hashlib.sha256(url.encode()).hexdigest(),cursor))
        current={(n['source'],n['id']):n for n in state['notices']}
        for n in old.get('notices',[]):
            notice_url(n)
            pr=matching_transition(n,reviewed,report,rules) if issue['number']==triage.AGGREGATE_ISSUE else None
            if pr is not None:
                archived={'notice':n,'reviewPR':pr}
                if archived not in state.setdefault('reviewedNotices',[]):state['reviewedNotices'].append(archived)
                continue
            if (not state['checksComplete'] or report.get('vendorNotices',{}).get('checksComplete') is False
                    or (n['source'],n['id'],n['contentSHA256']) not in reviewed):
                current.setdefault((n['source'],n['id']),n)
        state['notices']=[current[k] for k in sorted(current)]
        baselines={b['id']:b for b in state['baselineReviews']}
        completed={r['id'] for r in report.get('vendorNotices',{}).get('sources',[])
                   if r.get('reviewState')=='reviewed' and r.get('historyGap') is False}
        for b in old.get('baselineReviews',[]):
            if b['id'] not in completed:baselines.setdefault(b['id'],b)
        state['baselineReviews']=[baselines[k] for k in sorted(baselines)]
        if not state['checksComplete']:
            # A failed collector cannot silently remove a previously known gap.
            gaps={(g['collector'],g['source']):g for g in state['gaps']}
            for g in old.get('gaps',[]):gaps.setdefault((g['collector'],g['source']),g)
            state['gaps']=[gaps[k] for k in sorted(gaps)]
        if separate:
            current, proof = checkpoint(report, state, old, issue, env, report_path, prepare, api)
            if prepare:
                return {'action':'prepared','number':issue['number']}
            if issue['body'] == current['summary']:
                return {'action':'unchanged','number':issue['number'],'checkpoint':proof}
        elif {k:v for k,v in old.items() if k!='checkedAt'}=={k:v for k,v in state.items() if k!='checkedAt'}:
            if apply and 'pythonMaintenance' in report:
                stored = api.request(f"issues/{issue['number']}")
                if (stored.get('number') != issue['number'] or stored.get('state') != 'open'
                        or stored.get('user',{}).get('login') != 'github-actions[bot]'
                        or stored.get('body') != render(old) or 'pull_request' in stored):
                    raise ValueError('Unchanged maintenance readback differs')
            return {'action':'unchanged','number':issue['number']}
    resolved=not separate and state['checksComplete'] and not state['gaps'] and not state['notices'] and not state['baselineReviews'] and not state['operationalErrorCount'] and not state.get('candidates') and not state.get('pythonMaintenance')
    if not issue and resolved:return {'action':'none'}
    title = '安全監測：候選風險、官方公告與檢查狀態' if 'candidates' in state else '安全監測：覆蓋範圍與官方公告待確認'
    change={'title':'安全監測摘要' if separate else title,
            'body':current['summary'] if separate else render(state)}
    if issue and resolved:change.update(state='closed',state_reason='completed')
    if apply:
        if issue:
            if separate:
                now = api.request(f"issues/{issue['number']}")
                if (now.get('body') != issue['body'] or now.get('state') != 'open'
                        or now.get('number') != triage.AGGREGATE_ISSUE or 'pull_request' in now
                        or now.get('user',{}).get('login') != 'github-actions[bot]'):
                    raise ValueError('Monitor aggregate changed before publication')
            token=hashlib.sha256(json.dumps([old,{k:v for k,v in state.items() if k!='checkedAt'}],sort_keys=True).encode()).hexdigest()
            marker='<!-- myterm-monitor-review-change:'+token+' -->'
            changes=delta(old,state)
            comments=api.pages(f"issues/{issue['number']}/comments") if changes or resolved else []
            if (changes or resolved) and not any(c.get('user',{}).get('login')=='github-actions[bot]' and marker in c.get('body','') for c in comments):
                text=('覆蓋與公告待確認事項已處理完成。' if resolved else
                      f"監測紀錄更新：{len(state.get('candidateKeys',[]))} 筆候選、{len(state['notices'])} 則公告、{len(state['baselineReviews'])} 個公告來源及 {len(state['gaps'])} 項覆蓋待確認。")
                changes.sort(key=lambda text:(not text.startswith('優先待審'), '轉入候選' not in text and '新增候選' not in text))
                summary='\n'.join('- '+fmt.safe(line)[:240] for line in changes[:12])
                if len(changes)>12:summary+='\n其餘變更見完整監測報告。'
                api.request(f"issues/{issue['number']}/comments",'POST',{'body':marker+'\n'+text+'\n'+summary})
            api.request(f"issues/{issue['number']}",'PATCH',change)
        else:issue=api.request('issues','POST',change)
        stored=api.request(f"issues/{issue['number']}")
        if (stored.get('number')!=issue['number'] or
                stored.get('user',{}).get('login')!='github-actions[bot]' or
                stored.get('body')!=change['body'] or stored.get('title')!=change['title'] or
                stored.get('state')!=('closed' if resolved else 'open')):
            raise ValueError('Monitor review publication readback differs')
    if separate:
        return {'action':'update','number':issue['number'],'checkpoint':proof}
    return {'action':'resolve' if resolved else ('update' if managed else 'create'),'number':issue['number'] if issue else None}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--report',type=Path,required=True);parser.add_argument('--apply',action='store_true')
    parser.add_argument('--prepare',action='store_true')
    parser.add_argument('--previous',type=Path)
    args=parser.parse_args();repo=os.environ.get('GITHUB_REPOSITORY','')
    if repo!='crazy01100/myterm':raise ValueError('Unreviewed monitoring repository')
    issue_tools=load('sync-security-issues')
    report=json.loads(args.report.read_text())
    actual=load('security-source-review').source_check()
    if (args.prepare or args.apply) and report.get('monitorStateVersion') != 1:
        raise ValueError('A fresh checkpoint-enabled report is required')
    if (args.prepare or args.apply) and actual.get('publicationAuthorized') is not True:
        raise ValueError('Only verified default-branch monitoring may publish')
    if actual['policySHA256']!=report.get('sourceReview',{}).get('policySHA256'):
        raise ValueError('Monitor publication source policy differs from scan')
    if actual['checkoutCommit']!=report.get('sourceReview',{}).get('checkoutCommit'):
        raise ValueError('Monitor publication checkout differs from scan')
    # Persist only current projections. Older reports remain readable by restore/health.
    if args.apply and report.get('scanStatus') == 'complete':
        checked_maintenance(report, ROOT)
    projection=triage.publication(report)
    previous = json.loads(args.previous.read_bytes()) if args.previous and args.previous.is_file() else None
    result=synchronize(report,issue_tools.GitHub(repo),apply=args.apply,projection=projection,
                       previous=previous, report_path=args.report, prepare=args.prepare)
    if args.prepare:
        print('Prepared current monitor state and separate history')
        raise SystemExit(0)
    result['applied']=args.apply
    if args.apply and 'pythonMaintenance' in report and report.get('scanStatus')=='complete':
        result['maintenanceDigest']=monitor_state.maintenance_digest(report)
    if report.get('trackingVersion')==1 and args.apply:
        result.update(runId=int(os.environ['GITHUB_RUN_ID']),runAttempt=int(os.environ['GITHUB_RUN_ATTEMPT']))
    result['reportSHA256']=hashlib.sha256(args.report.read_bytes()).hexdigest()
    if 'riskTriage' in report:
        if args.apply:
            current=json.loads(args.report.with_name(monitor_state.CURRENT).read_bytes())
            triage.require_saved(report,issue_tools.GitHub(repo),projection=projection,current=current)
        result['candidateDigest']=triage.digest(projection[1])
    args.report.with_name('security-monitor-status-result.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result))
