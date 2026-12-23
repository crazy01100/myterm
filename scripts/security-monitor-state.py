"""Lossless storage for the bot-owned monitor aggregate in a GitHub Issue."""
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
