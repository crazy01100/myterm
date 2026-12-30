#!/usr/bin/env python3
"""Independent GET-only monitor health; never loads project packages or tests."""
import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import io
import zipfile
from pathlib import Path
import re
import subprocess
import tempfile

REPOSITORY = 'crazy01100/myterm'
WORKFLOW = 'security-checks.yml'


def latest_artifact(artifacts, *, now=None):
    """Artifact IDs and API list order are not chronological evidence."""
    now=now or dt.datetime.now(dt.timezone.utc)
    candidates=[];seen=set()
    for artifact in artifacts:
        identifier=artifact.get('id')
        if type(identifier) is not int or identifier<1 or identifier in seen:
            raise ValueError('Invalid or duplicate artifact identity')
        seen.add(identifier)
        stamp=dt.datetime.fromisoformat(artifact.get('created_at') or '')
        if stamp.tzinfo is None or stamp>now:
            raise ValueError('Invalid artifact creation time')
        candidates.append((stamp,artifact))
    if not candidates:raise ValueError('Missing artifact candidates')
    candidates.sort(key=lambda item:item[0],reverse=True)
    if len(candidates)>1 and candidates[0][0]==candidates[1][0]:
        raise ValueError('Ambiguous latest artifact; no ID fallback')
    return candidates[0][1]


def fetch(endpoint):
    r = subprocess.run([str(Path(__file__).resolve().parent/'project-gh.sh'), 'api', '--method', 'GET', endpoint], check=True,
                       capture_output=True, text=True, timeout=25)
    if len(r.stdout) > 8 * 1024 * 1024:
        raise ValueError('Health response exceeds limit')
    return json.loads(r.stdout)


def evaluate(workflow, runs, artifacts, *, now=None, max_hours=48):
    now = now or dt.datetime.now(dt.timezone.utc)
    if now.tzinfo is None or max_hours != 48:
        raise ValueError('Unreviewed health threshold')
    result = {'schemaVersion': 1, 'checkedAt': now.isoformat(), 'healthy': False,
              'status': 'unavailable', 'reason': '', 'maxAgeHours': max_hours,
              'scope': 'GitHub monitor workflow; not independent of GitHub availability'}
    if workflow.get('path') != '.github/workflows/'+WORKFLOW or workflow.get('state') != 'active':
        result.update(status='disabled', reason='Expected security monitor is not active')
        return result
    if not isinstance(runs, list) or not isinstance(artifacts, list):
        raise ValueError('Missing health evidence')
    good = []; trusted = []
    for run in runs:
        if (run.get('path', '').split('@')[0] == '.github/workflows/'+WORKFLOW
                and run.get('event') in ('schedule', 'workflow_dispatch')
                and run.get('head_branch') == 'main' and run.get('head_repository', {}).get('full_name') == REPOSITORY):
            timestamp = dt.datetime.fromisoformat(run['updated_at'])
            if timestamp.tzinfo is None or timestamp > now:
                raise ValueError('Invalid monitor timestamp')
            trusted.append((timestamp, run))
            if run.get('status')=='completed' and run.get('conclusion')=='success':
                good.append((timestamp, run))
    completed=[r for r in trusted if r[1].get('status')=='completed']
    if completed:
        _, latest=max(completed,key=lambda x:(x[0],x[1]['id']))
        if latest.get('conclusion')!='success':
            result.update(status='latest-run-failed',reason='Latest completed trusted monitor did not succeed',
                          runId=latest['id'],runURL=latest['html_url'])
            return result
    if not good:
        result.update(status='no-success', reason='No successful trusted monitor in bounded recent history')
        return result
    timestamp, run = max(good, key=lambda x: x[0])
    result.update(runId=run['id'], runURL=run['html_url'], lastSuccessfulRunAt=timestamp.isoformat())
    if now - timestamp > dt.timedelta(hours=max_hours):
        result.update(status='stale', reason='No successful monitor within 48 hours')
        return result
    if now - timestamp > dt.timedelta(hours=24):
        result.update(status='delayed', reason='No successful monitor within 24 hours')
        return result
    evidence = [a for a in artifacts if a.get('name') == 'security-monitor-state'
                and a.get('expired') is False and a.get('workflow_run', {}).get('id') == run['id']]
    if not evidence:
        result.update(status='missing-evidence', reason='Successful monitor has no retained evidence artifact')
        return result
    artifact=latest_artifact(evidence,now=now)
    result.update(status='healthy', healthy=True, reason='Recent successful monitor and retained evidence found',
                  artifactId=artifact['id'],artifactCreatedAt=artifact['created_at'],
                  runAttempt=run.get('run_attempt'), headSHA=run.get('head_sha'))
    return result



def rdp_module():
    spec=importlib.util.spec_from_file_location('rdp',Path(__file__).with_name('security-rdp.py'))
    component=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(component)
    return component

def historical_rdp_digest(report, commit):
    """Use today's verifier on the successful main run's data, never its code."""
    if (not isinstance(commit, str) or not re.fullmatch('[0-9a-f]{40}', commit)
            or report.get('sourceReview', {}).get('checkoutCommit') != commit):
        raise ValueError('Historical native commit mismatch')

    def git(*args, data=None):
        return subprocess.run(['git', '--no-replace-objects', *args],
                              cwd=Path(__file__).resolve().parents[1], input=data,
                              check=True, capture_output=True, timeout=30).stdout

    # Monitoring checks out full history. Never fetch a ref chosen by a report.
    if git('rev-parse', '--verify', commit + '^{commit}').strip() != commit.encode():
        raise ValueError('Expected a historical commit')
    git('merge-base', '--is-ancestor', commit, 'HEAD')
    # Only data read by security-rdp.source and security-native-applicability.
    # Read raw blobs without checkout hooks, filters, symlinks or executable bits.
    inputs = ('Native/RDP', 'Config/Security/rdp-sources.json',
              'Config/Security/native-applicability.json', 'Config/Security/app-licenses.json',
              'Sources/MySSHClient', 'Package.swift', 'Resources/Info.plist',
              'scripts/build-app.sh', 'scripts/swift-build-common.sh',
              'scripts/prepare-release-build.sh', 'scripts/verify-app.sh',
              'scripts/security-app-licenses.py')
    listing = git('ls-tree', '-rlz', commit, '--', *inputs)
    files = []
    total = 0
    for row in listing.removesuffix(b'\0').split(b'\0'):
        info, raw_name = row.split(b'\t', 1)
        name = raw_name.decode('utf-8')
        if name.startswith('Sources/MySSHClient/') and not name.endswith('.swift'):
            continue
        mode, kind, oid, size = info.split()
        if (mode not in (b'100644', b'100755') or kind != b'blob'
                or not re.fullmatch(b'[0-9a-f]{40}', oid)
                or not (name in inputs or name.startswith(('Native/RDP/', 'Sources/MySSHClient/')))
                or any(part in ('', '.', '..') for part in name.split('/'))):
            raise ValueError('Unexpected historical input')
        total += int(size)
        if total > 32 * 1024 * 1024 or len(files) >= 4096:
            raise ValueError('Historical native inputs exceed limit')
        files.append((name, oid, int(size)))
    blobs = io.BytesIO(git('cat-file', '--batch', data=b''.join(oid + b'\n' for _, oid, _ in files)))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        for name, oid, size in files:
            if blobs.readline().split() != [oid, b'blob', str(size).encode()]:
                raise ValueError('Historical blob mismatch')
            raw = blobs.read(size)
            if len(raw) != size or blobs.read(1) != b'\n':
                raise ValueError('Truncated historical blob')
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as output:
                output.write(raw)
        if blobs.read(1):
            raise ValueError('Unexpected historical blob data')
        return rdp_module().validate_historical(report, root)


def retained_report(blob, *, expected_run=None, require_rdp=False, restore=False):
    if len(blob)>8*1024*1024:
        raise ValueError('Health artifact exceeds limit')
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        if len(archive.namelist())!=len(set(archive.namelist())):
            raise ValueError('Duplicate health evidence entries')
        if not {'security-report.json','security-monitor-receipt.json'} <= set(archive.namelist()):
            raise ValueError('Missing scan or publication receipt')
        info=archive.getinfo('security-report.json')
        if info.file_size>8*1024*1024:
            raise ValueError('Health report exceeds limit')
        raw=archive.read(info); report=json.loads(raw)
        receipt_info=archive.getinfo('security-monitor-receipt.json')
        if receipt_info.file_size>65536:raise ValueError('Oversized notification receipt')
        receipt=json.loads(archive.read(receipt_info))
    if (receipt.get('schemaVersion')!=1 or receipt.get('complete') is not True
            or receipt.get('reportSHA256')!=hashlib.sha256(raw).hexdigest()
            or receipt.get('riskIssues')!='success' or receipt.get('noticeIssues')!='success'):
        raise ValueError('Monitor notification receipt is incomplete')
    if expected_run is not None:
        for field in ('runId','runAttempt','headSHA'):
            if expected_run.get(field) is None or receipt.get(field)!=expected_run[field]:
                raise ValueError('Notification receipt belongs to another run or attempt')
    if require_rdp or 'rdpCoverage' in report or 'rdpDigest' in receipt:
        if restore:
            if require_rdp or not expected_run:
                raise ValueError('Only an identified prior run can restore native history')
            native_digest = historical_rdp_digest(report, expected_run['headSHA'])
        else:
            native_digest = rdp_module().validate(report)
        if receipt.get('rdpDigest')!=native_digest:
            raise ValueError('Native desktop monitor evidence mismatch')
    if 'riskTriage' in report:
        spec=importlib.util.spec_from_file_location('health_triage',Path(__file__).with_name('security-risk-triage.py'))
        triage=importlib.util.module_from_spec(spec);spec.loader.exec_module(triage)
        expected=triage.digest(triage.candidate_payload(report))
        if receipt.get('candidateDigest')!=expected:
            raise ValueError('Candidate aggregate receipt missing or substituted')
    if ('trackingVersion' in report or 'issueBindingDigest' in receipt
            or 'monitorStateVersion' in report or 'checkpoint' in receipt):
        spec=importlib.util.spec_from_file_location('monitor_state',Path(__file__).with_name('security-monitor-state.py'))
        state=importlib.util.module_from_spec(spec);spec.loader.exec_module(state)
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            def publication(name):
                info=archive.getinfo(name)
                if info.file_size>8*1024*1024:raise ValueError('Oversized monitor publication')
                return json.loads(archive.read(info))
            risks=publication('security-issues-result.json')
            notices=publication('security-monitor-status-result.json')
            current=None
            if state.CURRENT in archive.namelist():
                if archive.getinfo(state.CURRENT).file_size > state.MAX_FILE:
                    raise ValueError('Oversized retained checkpoint')
                current=archive.read(state.CURRENT)
            state.verify_publications(report,receipt,risks,notices,current)
            state.verified_bindings(report,receipt,risks,notices)
    if report.get('scanStatus')!='complete' or report.get('errors')!=[] or not report.get('releaseTag'):
        raise ValueError('Retained monitor scan was incomplete')
    coverage=report.get('toolchainCoverage',{})
    rows=coverage.get('coverage',[])
    limits=coverage.get('supplierLimitations',[])
    if (coverage.get('schemaVersion')!=1 or coverage.get('checksComplete') is not True
            or coverage.get('errors')!=[] or not coverage.get('inventoryDigest') or not rows
            or any(r.get('checksComplete') is not True for r in rows)
            or coverage.get('status')!=('complete-with-supplier-limitations' if limits else 'complete')
            or (limits and coverage.get('allDependenciesScanned') is not False)):
        raise ValueError('Retained monitor lacks completed required checks and explicit supplier limits')
    stamp=dt.datetime.fromisoformat(report['checkedAt'])
    if stamp.tzinfo is None or not 0 <= (dt.datetime.now(dt.timezone.utc)-stamp).total_seconds() <= 48*3600:
        raise ValueError('Retained monitor report is stale')
    return {'coverageDigest':coverage['inventoryDigest'],'scanCheckedAt':report['checkedAt'],
            'coverageStatus':coverage['status'],'supplierLimitations':limits}


def artifact_bytes(identifier):
    if type(identifier) is not int or identifier<1:raise ValueError('Invalid artifact identity')
    return subprocess.run([str(Path(__file__).resolve().parent/'project-gh.sh'),'api','--method','GET',f'repos/{REPOSITORY}/actions/artifacts/{identifier}/zip'],
                          check=True,capture_output=True,timeout=25).stdout


def check(fetcher=fetch,download=artifact_bytes,*, require_rdp=False):
    workflow = fetcher(f'repos/{REPOSITORY}/actions/workflows/{WORKFLOW}')
    # Bounded search. A crowded history cannot become a false healthy result.
    runs = fetcher(f'repos/{REPOSITORY}/actions/workflows/{WORKFLOW}/runs?branch=main&per_page=100')['workflow_runs']
    artifacts = fetcher(f'repos/{REPOSITORY}/actions/artifacts?name=security-monitor-state&per_page=100')['artifacts']
    result=evaluate(workflow, runs, artifacts)
    if result['healthy']:
        try:
            result.update(retained_report(download(result['artifactId']),expected_run=result, require_rdp=require_rdp))
        except (OSError,ValueError,KeyError,TypeError,zipfile.BadZipFile,subprocess.SubprocessError):
            result.update(healthy=False,status='incomplete-evidence',reason='Retained artifact does not prove a complete recent scan')
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    try:
        result = check(require_rdp=True)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        result = {'schemaVersion': 1, 'healthy': False, 'status': 'unavailable',
                  'checkedAt':dt.datetime.now(dt.timezone.utc).isoformat(),
                  'reason': 'Health evidence unavailable: '+type(error).__name__}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result))
    return int(not result['healthy'])


if __name__ == '__main__':
    raise SystemExit(main())
