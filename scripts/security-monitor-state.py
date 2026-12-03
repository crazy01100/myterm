"""Lossless storage for the bot-owned monitor aggregate in a GitHub Issue."""
import base64
import json
import zlib

ISSUE_MARKER = '<!-- myterm-monitor-review:v1 -->'
STATE_PREFIX = '<!-- myterm-monitor-state:'
COMPRESSED = 'v2:zlib:'
END = ' -->'
MAX_BODY_BYTES = 60_000
MAX_STATE_BYTES = 1_048_576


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
