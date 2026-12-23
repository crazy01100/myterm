#!/usr/bin/env python3
"""Concise public risk records with lossless scan/resolution timestamps."""
import base64
import datetime as dt
import hashlib
import html
import json
import re
from zoneinfo import ZoneInfo

FORMAT = '<!-- myterm-security-format:2 -->\n'
SNAPSHOT = re.compile(r'<!-- myterm-security-snapshot:([A-Za-z0-9_=+-]+) -->')
FIELDS = ['id','component','scope','version','severity','status','url','fixedVersion','patches',
          'conditionalAcceptance','releaseTag','acceptedRisk','exceptionExpiresAt','exceptionExpired','dependencyPaths','impact','environmentObservations']
SCOPES = {'current-source':'目前來源','released-app':'已發布 App','development':'開發工具','verification-tool':'驗簽工具','github-actions':'GitHub Actions'}
LEVELS = {'critical':'嚴重風險','high':'高風險','moderate':'中風險','medium':'中風險','low':'低風險','info':'資訊','unknown':'待確認'}
IMPACTS = {'affected':'已確認受影響','not-affected':'已確認不受影響','needs-review':'待確認'}


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=False).encode()).hexdigest()


def safe(value):
    value=html.escape(str(value)).replace('@','&#64;').replace('\r',' ').replace('\n',' ')
    for char in ['\\','[',']','*','_','`']: value=value.replace(char,'\\'+char)
    return value


def display_time(value):
    stamp=dt.datetime.fromisoformat(value)
    if stamp.tzinfo is None: raise ValueError('Timestamp must include timezone')
    return stamp.astimezone(ZoneInfo('Asia/Taipei')).strftime('%Y-%m-%d %H:%M:%S（UTC+8）')


def public_finding(f):
    result={k:f[k] for k in FIELDS if k in f}
    if 'conditionalAcceptance' in result:
        result['conditionalAcceptance']={k:v for k,v in result['conditionalAcceptance'].items() if k in ['decisionId','revision','state','status','checkedAt','scope','accepted','reason']}
    if 'impact' in result:
        result['impact']={k:v for k,v in result['impact'].items() if k in ['status','reason','usage','reviewedCommit','reviewedAt','evidence','historical']}
    return result


def semantic(f):
    # Enrichment/formatting changes do not manufacture a risk-state transition.
    result = {k:f[k] for k in ['id','component','scope','version','severity','status','releaseTag','acceptedRisk','exceptionExpiresAt','exceptionExpired','environmentObservations'] if k in f}
    if 'conditionalAcceptance' in f:
        result['conditionalAcceptance']={k:v for k,v in f['conditionalAcceptance'].items() if k in ['decisionId','revision','state','status','accepted']}
    return result


def render(key,f,report,resolved=False,resolutions=None,applicability=None,candidate=None,withdrawal=None):
    f=public_finding(f);resolutions=list(resolutions or [])
    if resolved and not resolutions: resolutions=[report['checkedAt']]
    snapshot={'finding':f,'checkedAt':report['checkedAt'],'resolutions':resolutions}
    if withdrawal is not None:
        if (applicability is not None or candidate is not None or resolved
                or withdrawal.get('kind') != 'official-withdrawal'
                or not re.fullmatch('[a-f0-9]{64}',withdrawal.get('proofSHA256',''))
                or not isinstance(withdrawal.get('reason'),str)):
            raise ValueError('Invalid withdrawal review')
        display_time(withdrawal['checkedAt']);display_time(withdrawal['withdrawnAt'])
        snapshot['withdrawalReview']=withdrawal
    if applicability is not None:
        if (not isinstance(applicability,dict) or not re.fullmatch('[a-f0-9]{64}',applicability.get('proofSHA256',''))
                or not isinstance(applicability.get('reason'),str)):
            raise ValueError('Invalid applicability resolution')
        display_time(applicability['checkedAt'])
        snapshot['applicabilityResolution']=applicability
    if candidate is not None:
        if (applicability is not None or resolved or candidate.get('kind')!='candidate-monitoring'
                or type(candidate.get('aggregateIssue')) is not int or candidate['aggregateIssue']<1
                or candidate.get('key')!=key):
            raise ValueError('Invalid candidate transfer')
        snapshot['candidateTransfer']=candidate
    encoded=base64.urlsafe_b64encode(json.dumps(snapshot,ensure_ascii=False,sort_keys=True).encode()).decode()
    marker=f'<!-- myterm-security-risk:v1 key={key} digest={digest({"risk":f,"resolved":bool(resolutions)})} -->\n'
    title=f"[{LEVELS.get(f['severity'],'待確認')}] {f['component']}：{SCOPES[f['scope']]}安全風險（{f['id']}）"
    if applicability is not None:
        title=f"[不適用] {f['component']}：{SCOPES[f['scope']]}公告（{f['id']}）"
    if candidate is not None:
        title=f"[轉候選監測] {f['component']}：公告（{f['id']}）"
    if withdrawal is not None:
        title=f"[公告已撤回] {f['component']}：{SCOPES[f['scope']]}公告（{f['id']}）"
    if len(title)>240: raise ValueError('Issue title too long')
    body=marker+FORMAT+'<!-- myterm-security-snapshot:'+encoded+' -->\n'
    body+='- **公告**：['+safe(f['id'])+']('+f['url']+')\n'
    rows=[('元件',f['component']),('受影響範圍',SCOPES[f['scope']]),('目前版本',f['version']),('判斷','不適用' if applicability is not None else '版本命中' if f['status']=='affected' else '待確認')]
    if f.get('patches'):
        values=[]
        for patch in f['patches']:
            value='、'.join(patch['fixedVersions']) if patch['status']=='available' else ('上游尚未提供' if patch['status']=='unavailable' else '待確認')
            values.append(patch['currentVersion']+' → '+value)
        rows.append(('修補版本','；'.join(values)))
    else: rows.append(('修補版本',f.get('fixedVersion') or '待確認'))
    impact=f.get('impact',{})
    rows.append(('實際影響','已確認不受影響' if applicability is not None else IMPACTS.get(impact.get('status'),'待確認')))
    if impact.get('usage'): rows.append(('使用路徑',impact['usage']))
    elif f.get('dependencyPaths'): rows.append(('相依路徑','；'.join(f['dependencyPaths'])))
    if impact.get('reason'): rows.append(('評估依據',impact['reason']))
    if impact.get('reviewedCommit'):
        rows.append(('評估基準'+('（歷史）' if impact.get('historical') else ''),impact['reviewedCommit'][:12]))
        rows.append(('評估時間',display_time(impact['reviewedAt'])))
    if f.get('releaseTag'): rows.append(('正式版本',f['releaseTag']))
    if f.get('environmentObservations'):
        names={'ci':'CI','local':'本機','deployment':'部署'}
        rows.append(('觀測環境','；'.join(names.get(o['environment'],o['environment'])+'／'+o['origin']+'／'+', '.join(o['versions']) for o in f['environmentObservations'])))
    conditional=f.get('conditionalAcceptance')
    if conditional:
        rows.extend([('處理方式','限定用途、條件式風險接受' if conditional.get('state')=='active' else '條件式決策：'+str(conditional.get('state'))),
                     ('適用範圍',conditional.get('scope','待確認')),
                     ('條件檢查','符合' if conditional.get('accepted') else '待確認／不符合'),
                     ('最近複核',display_time(conditional['checkedAt']))])
        if not conditional.get('accepted'): rows.append(('複核結果',conditional.get('reason','待確認')))
    if f.get('exceptionExpiresAt'):
        rows.extend([('暫時例外','有效' if f.get('acceptedRisk') else '已到期或無效'),('例外期限',display_time(f['exceptionExpiresAt']))])
    rows.append(('掃描時間',display_time(report['checkedAt'])))
    if withdrawal is not None:
        # Keep the original finding in the snapshot; current text must not
        # mislabel a withdrawn notice as a package repair or an active risk.
        rows=[(k,v) for k,v in rows if k not in ('判斷','修補版本','實際影響','評估依據')]
        rows.extend([('判斷','官方公告已撤回；非套件修補'),('撤回時間',display_time(withdrawal['withdrawnAt'])),
                     ('評估依據',withdrawal['reason'])])
    body+='\n'.join('- **'+k+'**：'+safe(v) for k,v in rows)+'\n'
    links=[]
    for index,url in enumerate(impact.get('evidence',[]),1):
        if not re.fullmatch(r'https://github\.com/[A-Za-z0-9_./#-]+',url): raise ValueError('Invalid evidence URL')
        links.append(f'[來源 {index}]({url})')
    if links: body+='\n評估來源：'+'、'.join(links)+'\n'
    if resolutions:
        body+='\n## 解除紀錄\n'
        for stamp in resolutions: body+='- '+display_time(stamp)+'：本次掃描已不再命中此風險。\n'
    if applicability is not None:
        body+='\n## 不適用結案\n- '+display_time(applicability['checkedAt'])+'：'+safe(applicability['reason'])+'\n'
        body+='- 原始版本命中及嚴重度保留；此判定不是套件已修補或風險例外。證據失效且仍命中時重新評估並開啟原紀錄。\n'
    if candidate is not None:
        body+='\n## 轉入候選監測\n'
        body+='- 已保存至 #'+str(candidate['aggregateIssue'])+'；獨立修補 Issue 關閉，原始命中與歷史保留。\n'
        body+='- 尚未建立受影響操作與正常專案用途的具體連結；不是已修補、已確認不適用或風險例外。\n'
        body+='- 出現具體適用／交付影響證據時重新開啟原 Issue。\n'
    if withdrawal is not None:
        body+='\n## 官方撤回審閱\n- '+display_time(withdrawal['checkedAt'])+'：'+safe(withdrawal['reason'])+'\n'
        body+='- 保留原始版本命中及嚴重度；不是套件已修補或新增風險例外。正式監測及健康驗證完成後由維護者結案。\n'
        body+='- 官方恢復公告、撤回證據或精確工具條件失效時，恢復待審並重新開啟原紀錄。\n'
    return title,body


def parse_body(body):
    match=SNAPSHOT.search(body)
    if match:
        if len(match[1])>100000: raise ValueError('Oversized Issue snapshot')
        result=json.loads(base64.urlsafe_b64decode(match[1]))
        display_time(result['checkedAt'])
        for value in result['resolutions']: display_time(value)
        result['finding']=public_finding(result['finding'])
        return result
    # Only the known legacy renderer is migrated; unknown human additions remain untouched.
    lines=body.splitlines()
    rows={}
    allowed=('<!-- myterm-security-risk:v1 ', '## 掃描已完成，', '## 本次完整掃描已不再命中',
             '- **', '[查看上游公告](', '建議動作：', '本次紀錄的掃描時間：', '## 解除紀錄',
             '本次完整來源／正式版掃描已不再命中此風險。時間：')
    for line in lines:
        if line and not line.startswith(allowed): raise ValueError('Unrecognized legacy Issue content')
        row=re.fullmatch(r'- \*\*([^*]+)\*\*：(.*)',line)
        if row: rows[row[1]]=html.unescape(row[2])
    link=re.search(r'\[查看上游公告\]\((https://[^)]+)\)',body)
    checked=re.search(r'本次紀錄的掃描時間：([^\s]+)',body)
    if not link or not checked: raise ValueError('Legacy Issue missing source or timestamp')
    inverse={v:k for k,v in SCOPES.items()}
    f={'id':rows['公告'],'component':rows['元件'],'scope':inverse[rows['受影響範圍']],
       'version':rows['版本／revision'],'status':'affected' if rows['判斷'].startswith('版本命中') else 'needs-review',
       'severity':'unknown','url':link[1]}
    if '正式版本' in rows:f['releaseTag']=rows['正式版本']
    if '例外期限' in rows:
        f.update(exceptionExpiresAt=rows['例外期限'],acceptedRisk=rows.get('暫時例外','').startswith('有效'))
    if rows.get('上游修補資訊') and not rows['上游修補資訊'].startswith('請依公告'):f['fixedVersion']=rows['上游修補資訊']
    resolutions=re.findall(r'本次完整來源／正式版掃描已不再命中此風險。時間：([^。\s]+)',body)
    result={'finding':f,'checkedAt':checked[1],'resolutions':resolutions}
    display_time(result['checkedAt'])
    for value in resolutions:display_time(value)
    return result


def parse_issue(issue):
    snapshot=parse_body(issue['body'])
    if FORMAT not in issue['body']:
        levels={v:k for k,v in LEVELS.items()};levels['中風險']='moderate'
        label=re.match(r'\[([^]]+)\]',issue['title'])
        snapshot['finding']['severity']=levels.get(label[1] if label else '', 'unknown')
    return snapshot
