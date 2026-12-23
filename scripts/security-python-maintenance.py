"""Project Python lifecycle reminders. No network, Issue writes or release decisions."""
import datetime as dt
import json
import re

TAIPEI = dt.timezone(dt.timedelta(hours=8))
ORIGINS = {'python-runtime/cpython', 'security-tools/cpython'}
ACTIONS = {
    'regular': '例行維護中',
    'assess': '距例行修正結束不超過 180 天，請盤點下一個穩定分支與兩平台封裝。',
    'plan': '距例行修正結束不超過 90 天，請提交升級或延後計劃。',
    'security': '已過預定例行修正日，請核實維護階段並每月重評升級。',
    'replacement': '距安全維護結束不超過 12 個月，請確認替代方案。',
    'migration': '距安全維護結束不超過 6 個月，請確認遷移及回復時程。',
    'end': '已達預定安全維護結束月份，請立即核實支援狀態與替代方案。',
    'unknown': '官方維護日期缺漏或不一致，請複核。',
}


DECISIONS = {'maintain':'維持目前版本', 'evaluate':'評估升級', 'planned':'已安排升級', 'deferred':'延期複核'}


def date(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', value):
        raise ValueError('Expected calendar date')
    return dt.date.fromisoformat(value)


def evaluate(policy, today):
    """A stable projection for this branch. Never infer an exact EOL day from a month."""
    version = policy['pythonVersion']
    if not re.fullmatch(r'3\.[0-9]+\.[0-9]+', version):
        raise ValueError('Invalid managed Python identity')
    branch = version.rsplit('.', 1)[0]
    result = dict(branch=branch, stage='unknown', reviewDue=True)
    data = policy.get('maintenance')
    if not isinstance(data, dict) or data.get('branch') != branch:
        return result
    try:
        last = date(data['lastRegular'])
        end = date(data['securityThrough']+'-01')
        if last >= end or not re.fullmatch('[0-9]{4}', data['pep']):
            return result
    except (KeyError, ValueError, TypeError):
        return result

    remaining = (end.year-today.year)*12 + end.month-today.month
    days = (last-today).days
    stage = ('end' if remaining <= 0 else 'migration' if remaining <= 6 else
             'replacement' if remaining <= 12 else 'security' if days < 0 else
             'plan' if days <= 90 else 'assess' if days <= 180 else 'regular')
    result.update(stage=stage, lastRegular=last.isoformat(), securityThrough=data['securityThrough'],
                  pep=data['pep'])
    decision = data.get('decision')
    result['decision'] = DECISIONS.get(decision, '待核對') if isinstance(decision, str) else '待核對'
    try:
        reviewed = date(data['reviewedOn'])
        if reviewed > today or reviewed.year == dt.MAXYEAR:
            return result
        # Review in the first week of the next quarter, monthly in security-only support.
        month = reviewed.month if today > last else ((reviewed.month-1)//3+1)*3
        due = dt.date(reviewed.year + month//12, month%12+1, 7)
        if 'nextReview' in data:
            due = min(due, date(data['nextReview']))
        result.update(reviewedOn=reviewed.isoformat(), reviewBy=due.isoformat(),
                      reviewDue=today >= due or result['decision'] == '待核對')
    except (KeyError, ValueError, TypeError):
        pass
    return result


def from_report(report, root):
    stamp = dt.datetime.fromisoformat(report['checkedAt'])
    if stamp.tzinfo is None:
        raise ValueError('Missing maintenance scan timezone')
    policy = json.loads((root/'Config/Security/python-runtime.json').read_bytes())
    runtime = report['runtimeAdvisories']['python']
    rows = runtime['sources']
    if (runtime.get('status') != 'complete' or runtime.get('collector') != 'python'
            or len(rows) != 2 or {r['origin'] for r in rows} != ORIGINS
            or any(r['version'] != policy['pythonVersion'] for r in rows)):
        raise ValueError('Python maintenance requires both approved runtime origins')
    return evaluate(policy, stamp.astimezone(TAIPEI).date())


def action(item):
    message = ACTIONS[item['stage']]
    if item['reviewDue'] and item['stage'] != 'unknown':
        message += ' 請重新核對 Python 官方時程。'
    return message


def change(previous, current):
    if not current or current == previous:
        return None
    deadlines = ('lastRegular','securityThrough')
    changed = (previous and previous['branch'] == current['branch']
               and any(previous.get(k) != current.get(k) for k in deadlines))
    due = current['reviewDue'] and (not previous or previous['branch'] != current['branch']
                                    or not previous.get('reviewDue'))
    escalated = current['stage'] != 'regular' and (not previous or
        (previous['branch'], previous['stage']) != (current['branch'], current['stage']))
    if changed or due or escalated:
        return 'Python '+current['branch']+' 維護提醒 · '+('官方期限變更。' if changed else '')+action(current)
    return None


def section(item):
    link = 'https://devguide.python.org/versions/'
    if 'pep' in item:
        link = 'https://peps.python.org/pep-'+item['pep']+'/'
    lines = ['## 工具維護提醒', f"- [Python {item['branch']}]({link}) · {action(item)}"]
    if 'lastRegular' in item:
        lines.append(f"- 預定最後例行修正日 {item['lastRegular']}，安全維護至 {item['securityThrough']}。")
    if 'reviewBy' in item:
        lines.append(f"- 專案維護者於 {item['reviewedOn']} 核對，{item['decision']}。下次核對期限 {item['reviewBy']}（台北時間）。")
    return '\n'+'\n'.join(lines)+'\n'
