"""Check publication on GitHub's public advisory endpoints without sending credentials."""
import http.client
import json
from pathlib import Path
import re
import runpy
import sys
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
LIMIT = 4 * 1024 * 1024
ROUTE = re.compile(r'(?:repos/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+/security-advisories|advisories)'
                   r'/(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})')


class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError('duplicate field')
    return dict(pairs)


def refusal_reason(response):
    """Classify a denial without logging response data or authorizing a retry."""
    if response.headers.get('X-RateLimit-Remaining') == '0':
        return 'quota-exhausted'
    if response.headers.get_content_type() == 'application/json':
        try:
            payload = json.loads(response.read(8192), object_pairs_hook=unique)
        except (ValueError, RecursionError):
            payload = None
        message = payload.get('message') if isinstance(payload, dict) else None
        if isinstance(message, str):
            text = message.lower()
            if 'secondary rate limit' in text:
                return 'secondary-rate-limit'
            if text.startswith('api rate limit exceeded'):
                return 'rate-limit'
            if text.startswith(('resource not accessible', 'requires authentication')):
                return 'access-denied'
    if response.headers.get('Retry-After') is not None:
        return 'retry-after'
    return 'http'


def check(path, opener):
    route = ROUTE.fullmatch(path)
    if not route or any(part in ('.', '..') for part in path.split('/')):
        raise ValueError('invalid advisory path')
    url = 'https://api.github.com/' + path
    request = urllib.request.Request(url, method='GET', headers={
        'Accept': 'application/vnd.github+json', 'User-Agent': 'MyTerm-public-advisory-monitor'})
    status = 0
    try:
        try:
            response = opener.open(request, timeout=30)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            status = response.getcode()
            if response.geturl() != url:
                return status, 'http'
            if status in (403, 429):
                return status, refusal_reason(response)
            if status not in (200, 404):
                return status, 'http'
            if (response.headers.get_content_type() != 'application/json'
                    or response.headers.get('Retry-After') is not None):
                return status, 'headers'
            raw = response.read(LIMIT + 1)
            length = response.headers.get('Content-Length')
            if not raw or len(raw) > LIMIT or (length is not None and int(length) != len(raw)):
                return status, 'length'
            payload = json.loads(raw, object_pairs_hook=unique)
            if isinstance(payload, dict):
                if (status == 404 and str(payload.get('status')) == '404'
                        and payload.get('message') == 'Not Found'
                        and not {'ghsa_id', 'errors', 'vulnerabilities'}.intersection(payload)):
                    return status, 'not-found'
                if status == 200 and payload.get('ghsa_id') == route[1]:
                    return status, 'published'
            return status, 'payload'
    except TimeoutError:
        return status, 'timeout'
    except (ValueError, RecursionError):
        return status, 'payload'
    except (OSError, http.client.HTTPException):
        return status, 'transport'


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('Expected one public advisory path')
    tools = runpy.run_path(str(ROOT/'scripts/python-toolchain.py'))
    status, result = check(sys.argv[1], tools['https_opener'](ROOT, NoRedirects()))
    print(json.dumps({'status': status, 'result': result}))
    sys.exit(0 if result in ('not-found', 'published') else 1)
