"""Verify monitor checkpoints, publication bindings and legacy Issue state."""
import base64
import hashlib
import json
import re
import zlib

ISSUE_MARKER = '<!-- myterm-monitor-review:v1 -->'
STATE_PREFIX = '<!-- myterm-monitor-state:'
COMPRESSED = 'v2:zlib:'
END = ' -->'
MAX_BODY_BYTES = 60_000
MAX_STATE_BYTES = 1_048_576


def binding_digest(bindings):
    """Compact, one-to-one bot identities. Never derive authority from a title."""
    if not isinstance(bindings, dict) or len(bindings)>1000:
        raise ValueError('Invalid Issue binding index')
    numbers=set()
    for key, b in bindings.items():
        if (not re.fullmatch('[0-9a-f]{64}',key) or not isinstance(b,dict)
                or type(b.get('number')) is not int or b['number']<=0 or b['number'] in numbers
                or not re.fullmatch('[0-9a-f]{64}',b.get('snapshot',''))
                or b.get('environment') not in ('local','ci','deployment')
                or not isinstance(b.get('origins'),list) or not b['origins']
                or any(not isinstance(o,str) or not o for o in b['origins'])
                or sorted(set(b['origins']))!=b['origins']
                or type(b.get('protected')) is not bool):
            raise ValueError('Ambiguous or incomplete Issue binding')
        if 'manualClosure' in b:
            record=b['manualClosure']
            if (not isinstance(record,dict) or not re.fullmatch('[0-9a-f]{64}',record.get('previousSnapshot',''))
                    or record['previousSnapshot']==b['snapshot']
                    or any(type(record.get(k)) is not int or record[k]<=0 for k in ('actorId','eventId'))
                    or not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z',record.get('closedAt',''))):
                raise ValueError('Invalid manual completion evidence')
        numbers.add(b['number'])
    return hashlib.sha256(json.dumps(bindings,sort_keys=True).encode()).hexdigest()


def maintenance_digest(report):
    item = report['pythonMaintenance']
    if not isinstance(item, dict) or not item:
        raise ValueError('Invalid Python maintenance record')
    return hashlib.sha256(json.dumps(item, sort_keys=True).encode()).hexdigest()


def verified_bindings(report, receipt, result, notices):
    """Only a completed same-report publication can establish bot provenance."""
    if (report.get('trackingVersion')!=1 or receipt.get('complete') is not True
            or report.get('gateEvaluation',{}).get('purpose')!='monitor'
            or report['sourceReview'].get('sourceVerified') is not True
            or report['sourceReview'].get('grantsRiskException') is not False
            or receipt.get('headSHA')!=report['sourceReview']['checkoutCommit']
            or any(item.get('applied') is not True or item.get('reportSHA256')!=receipt['reportSHA256']
                   or item.get('candidateDigest')!=receipt['candidateDigest']
                   or item.get('runId')!=receipt['runId'] or item.get('runAttempt')!=receipt['runAttempt']
                   for item in (result,notices))
            or binding_digest(result['issueBindings'])!=receipt['issueBindingDigest']):
        raise ValueError('Unverified original Issue index')
    # Pre-maintenance receipts have none of these fields. Never mix old and new evidence.
    if 'pythonMaintenance' in report or 'maintenanceDigest' in receipt or 'maintenanceDigest' in notices:
        if ('pythonMaintenance' not in report or notices.get('maintenanceDigest') != maintenance_digest(report)
                or receipt.get('maintenanceDigest') != notices.get('maintenanceDigest')):
            raise ValueError('Maintenance readback differs from the monitored branch')
    return result['issueBindings']


def issue_body(state, visible):
    raw = json.dumps(state, sort_keys=True).encode('utf-8')
    if len(raw) > MAX_STATE_BYTES:
        raise ValueError('Monitor state exceeds decoded size limit')

    prefix = ISSUE_MARKER + '\n' + STATE_PREFIX
    suffix = END + '\n' + visible
    available = MAX_BODY_BYTES - len(prefix) - len(suffix.encode('utf-8'))
    # Preserve the original representation for Issues that already fit.
    if 4 * ((len(raw) + 2) // 3) <= available:
        payload = base64.urlsafe_b64encode(raw).decode('ascii')
    else:
        payload = COMPRESSED + base64.b64encode(zlib.compress(raw)).decode('ascii')
        if len(payload) > available:
            raise ValueError('Monitor aggregate exceeds publication bound; nothing was dropped')
    return prefix + payload + suffix


def read_state(body):
    if len(body.encode('utf-8')) > MAX_BODY_BYTES:
        raise ValueError('Monitor aggregate exceeds publication bound')
    marker, _, rest = body.partition('\n')
    line = rest.partition('\n')[0]
    if (marker != ISSUE_MARKER or body.count(STATE_PREFIX) != 1 or
            not line.startswith(STATE_PREFIX) or not line.endswith(END)):
        raise ValueError('Unrecognized monitor review state; preserve it')
    payload = line[len(STATE_PREFIX):-len(END)]
    if payload.startswith(COMPRESSED):
        packed = base64.b64decode(payload[len(COMPRESSED):], validate=True)
        decoder = zlib.decompressobj()
        try:
            raw = decoder.decompress(packed, MAX_STATE_BYTES + 1)
        except zlib.error as error:
            raise ValueError('Invalid compressed monitor state') from error
        if len(raw) > MAX_STATE_BYTES or not decoder.eof or decoder.unused_data:
            raise ValueError('Incomplete, trailing or oversized compressed monitor state')
    else:
        raw = base64.b64decode(payload, altchars=b'-_', validate=True)
    state = json.loads(raw.decode('utf-8'))
    if not isinstance(state, dict):
        raise ValueError('Monitor state must be an object')
    return state


# The Issue carries a small, stable digest. The run archive is the source of
# the actual observations, including all candidates omitted from the display.
CURRENT = 'security-monitor-current.json'
ARCHIVE = 'security-monitor-history.json'
REPORT = 'security-report.json'
STAGED = (REPORT, CURRENT, ARCHIVE)
MAX_FILE = 8 * 1024 * 1024
REPO = 'crazy01100/myterm'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def run_identity(env):
    if (env.get('GITHUB_ACTIONS') != 'true' or env.get('GITHUB_REPOSITORY') != REPO
            or env.get('GITHUB_REF') != 'refs/heads/main'
            or env.get('GITHUB_EVENT_NAME') not in ('workflow_dispatch', 'schedule')
            or not re.fullmatch('[a-f0-9]{40}', env.get('GITHUB_SHA', ''))
            or any(not re.fullmatch('[1-9][0-9]*', env.get(k, ''))
                   for k in ('GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT'))):
        raise ValueError('Expected a trusted main monitor')
    return dict(runId=int(env['GITHUB_RUN_ID']), runAttempt=int(env['GITHUB_RUN_ATTEMPT']),
                headSHA=env['GITHUB_SHA'])


def summary_marker(status):
    return dict(summaryVersion=1, statusSHA256=sha(encode(status)),
                candidateDigest=status['candidateDigest'],
                triagePolicySHA256=status['triagePolicySHA256'])


def validate_current(current, report, identity, report_sha, candidate_digest):
    if (not isinstance(current,dict) or not isinstance(current.get('status'),dict)
            or not isinstance(current.get('summary'),str)
            or report.get('monitorStateVersion') != 1 or report.get('trackingVersion') != 1
            or current.get('schemaVersion') != 1
            or any(current[k] != identity[k] for k in ('headSHA', 'runId', 'runAttempt'))
            or current['headSHA'] != report['sourceReview']['checkoutCommit']
            or current['reportSHA256'] != report_sha
            or not re.fullmatch('[a-f0-9]{64}', current['historySHA256'])):
        raise ValueError('Monitor checkpoint does not match the scan or run')
    status = current['status']
    if (status['candidateDigest'] != candidate_digest
            or status['triagePolicySHA256'] != report['riskTriage']['policySHA256']
            or status.get('pythonMaintenance') != report.get('pythonMaintenance')
            or read_state(current['summary']) != summary_marker(status)):
        raise ValueError('Monitor summary or candidate evidence does not match')


def publication_proof(current_raw, artifact_id, archive_sha):
    if (type(artifact_id) is not int or artifact_id < 1
            or not re.fullmatch('sha256:[0-9a-f]{64}', archive_sha)):
        raise ValueError('Invalid checkpoint artifact identity')
    return dict(currentSHA256=sha(current_raw), artifactId=artifact_id, artifactDigest=archive_sha)


def verify_publications(report, receipt, risks, notices, current_raw):
    proofs = [item.get('checkpoint') for item in (receipt, risks, notices)]
    if 'monitorStateVersion' not in report and current_raw is None and all(p is None for p in proofs):
        return  # Legacy receipt. Its Issue bindings are still checked separately.
    if not current_raw or len(current_raw) > MAX_FILE or not all(isinstance(p, dict) for p in proofs):
        raise ValueError('Missing retained monitor checkpoint')
    proof = proofs[0]
    expected = publication_proof(current_raw, proof['artifactId'], proof['artifactDigest'])
    if (any(p != expected for p in proofs) or notices.get('number') != 183
            or notices.get('action') not in ('update', 'unchanged') or risks.get('complete') is False):
        raise ValueError('Different monitor checkpoints were used for publication')
    current = json.loads(current_raw)
    validate_current(current, report, receipt, receipt['reportSHA256'], receipt['candidateDigest'])


def verify_upload(meta, blob, files, identity, artifact_id):
    """Compare the archive to the original local bytes, not just to its own hash."""
    import io
    import zipfile
    run = meta['workflow_run']
    name = f"monitor-snapshot-{identity['runId']}-{identity['runAttempt']}"
    if (meta['id'] != artifact_id or meta['name'] != name or meta['expired'] is not False
            or run['id'] != identity['runId'] or run['head_sha'] != identity['headSHA']
            or run['head_branch'] != 'main' or not 0 < len(blob) == meta['size_in_bytes'] <= 3*MAX_FILE
            or meta['digest'] != 'sha256:'+sha(blob) or set(files) != set(STAGED)):
        raise ValueError('Untrusted monitor snapshot artifact')
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        if sorted(z.namelist()) != sorted(STAGED):
            raise ValueError('Incomplete or ambiguous monitor snapshot')
        for name, raw in files.items():
            if not 0 < z.getinfo(name).file_size == len(raw) <= MAX_FILE or z.read(name) != raw:
                raise ValueError('Uploaded monitor snapshot differs from the original')
    return publication_proof(files[CURRENT], artifact_id, meta['digest'])


def readback(report_path, report, api, env, candidate_digest):
    """Each writer independently reads the same locked upload before mutating Issues."""
    import subprocess
    from pathlib import Path
    identity = run_identity(env)
    artifact_id = int(env['MONITOR_SNAPSHOT_ID'])
    if artifact_id < 1:
        raise ValueError('Missing snapshot upload')
    files = {name: report_path.with_name(name).read_bytes() for name in STAGED}
    if json.loads(files[REPORT]) != report:
        raise ValueError('Scan changed during publication')
    current = json.loads(files[CURRENT])
    validate_current(current, report, identity, sha(files[REPORT]), candidate_digest)
    if current['historySHA256'] != sha(files[ARCHIVE]):
        raise ValueError('Monitor history changed')
    path = f'actions/artifacts/{artifact_id}'
    meta = api.request(path)
    blob = subprocess.run([str(Path(__file__).with_name('project-gh.sh')), 'api', '--method', 'GET',
                           f'repos/{REPO}/{path}/zip'], check=True, capture_output=True, timeout=40).stdout
    return current, verify_upload(meta, blob, files, identity, artifact_id)
