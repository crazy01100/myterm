#!/usr/bin/env python3
"""Watch official notices that need not have a CVE or package advisory yet."""
import datetime as dt
import hashlib
from html.parser import HTMLParser
import http.client
import importlib.util
import json
from pathlib import Path
import re
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
CONFIG='Config/Security/vendor-notices.json'
SOURCES={
    'python-blog':('https://blog.python.org/feeds/posts/default?alt=atom&max-results=25','blog.python.org'),
    'node-blog':('https://nodejs.org/en/feed/blog.xml','nodejs.org'),
    'firebase-releases':('https://github.com/firebase/firebase-tools/releases.atom','github.com'),
    'cryptography-releases':('https://github.com/pyca/cryptography/releases.atom','github.com'),
    'firestore-releases':('https://docs.cloud.google.com/feeds/fs-release-notes.xml','docs.cloud.google.com'),
}


def https_context(root):
    spec = importlib.util.spec_from_file_location('python_toolchain', ROOT/'scripts/python-toolchain.py')
    trust = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(trust)
    return trust.https_context(root)


def fetch(identifier):
    url,host=SOURCES[identifier]
    request=urllib.request.Request(url,headers={'User-Agent':'MyTerm-official-notice-monitor'})
    with urllib.request.urlopen(request,context=https_context(ROOT),timeout=30) as response:
        destination=urllib.parse.urlsplit(response.url)
        if (destination.scheme!='https' or destination.hostname!=host or destination.port not in (None,443)
                or destination.username or destination.password):
            raise ValueError('Official feed redirected outside its provider')
        raw=response.read(4*1024*1024+1)
    if len(raw)>4*1024*1024:raise ValueError('Official feed exceeds limit')
    return raw


# Only an exact policy entry can opt an existing Node feed URL into article review.
ARTICLE_MAX_BYTES = 1024 * 1024


class MainArticle(HTMLParser):
    """Locate the complete, unique main element in the published HTML."""
    def __init__(self):
        super().__init__()
        self.start = None
        self.end = None

    def handle_starttag(self, tag, attrs):
        if tag == 'main':
            if self.start is not None or dict(attrs).get('id') != 'main':
                raise ValueError('Ambiguous official article')
            line, column = self.getpos()
            self.start = (line, column + len(self.get_starttag_text()))

    def handle_endtag(self, tag):
        if tag == 'main':
            if self.start is None or self.end is not None:
                raise ValueError('Unexpected end of official article')
            self.end = self.getpos()


def article_digest(raw):
    if len(raw) > ARTICLE_MAX_BYTES:
        raise ValueError('Official article exceeds size limit')
    text = raw.decode('utf-8')
    parser = MainArticle()
    parser.feed(text)
    parser.close()
    if parser.start is None or parser.end is None:
        raise ValueError('Missing complete official article')
    lines = text.split('\n')
    def offset(position):
        line, column = position
        return sum(len(part) + 1 for part in lines[:line - 1]) + column
    body = text[offset(parser.start):offset(parser.end)]
    if not body.strip():
        raise ValueError('Empty official article')
    return hashlib.sha256(body.encode('utf-8')).hexdigest()


def reviewed_node_url(root):
    rules=json.loads((root/'Config/Security/risk-triage.json').read_bytes())['preannouncements']
    if not rules:
        return None
    if (len(rules)!=1 or rules[0].get('source')!='node-blog'
            or not re.fullmatch(r'https://nodejs\.org/en/blog/vulnerability/[a-z0-9-]+', rules[0].get('url',''))
            or hashlib.sha256(rules[0]['url'].encode()).hexdigest()!=rules[0].get('id')):
        raise ValueError('Unreviewed article source')
    return rules[0]['url']


def fetch_node_article(root):
    url=reviewed_node_url(root)
    if not url:raise ValueError('Missing reviewed article')
    # A moved page needs a new source review.
    opener = urllib.request.build_opener(
        NoArticleRedirect(),
        urllib.request.HTTPSHandler(context=https_context(root)))
    request = urllib.request.Request(url, headers={'User-Agent': 'MyTerm-official-notice-monitor'})
    with opener.open(request, timeout=30) as response:
        if response.status != 200 or response.url != url or response.headers.get_content_type() != 'text/html':
            raise ValueError('Unexpected official article response')
        return response.read(ARTICLE_MAX_BYTES + 1)


class NoArticleRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('Official article must not redirect')


def watched_node_entry(current, root):
    url=reviewed_node_url(root)
    if not url:return None
    matches=[row for row in current if row['url']==url and row['id']==hashlib.sha256(url.encode()).hexdigest()]
    if len(matches) != 1:
        raise ValueError('Required Node preannouncement is missing')
    return matches[0]


def bind_article(row, raw):
    body_sha = article_digest(raw)
    feed_sha = row['contentSHA256']
    row.update(articleSHA256=body_sha, feedSHA256=feed_sha,
               contentSHA256=hashlib.sha256((feed_sha + ':' + body_sha).encode('ascii')).hexdigest())



def entries(raw, identifier):
    if re.search(br'<!\s*(?:DOCTYPE|ENTITY)\b',raw,re.I):
        raise ValueError('Feed DTD/entity declarations are not supported')
    root=ET.fromstring(raw)
    atom='{http://www.w3.org/2005/Atom}'
    items=root.findall(atom+'entry') if root.tag==atom+'feed' else root.findall('./channel/item')
    if not items or len(items)>2000:raise ValueError('Missing or oversized official feed')
    output=[];seen=set()
    for item in items:
        is_atom=item.tag==atom+'entry';prefix=atom if is_atom else ''
        def content(name):return ''.join(item.find(prefix+name).itertext()) if item.find(prefix+name) is not None else ''
        title=content('title').strip()
        if is_atom:
            links=[x.get('href','') for x in item.findall(atom+'link') if x.get('rel','alternate')=='alternate']
            url=links[0] if len(links)==1 else ''
            stamp=content('published') or content('updated');body=content('content') or content('summary')
        else:
            url=content('link').strip();stamp=content('pubDate');body=content('description')
        parsed=urllib.parse.urlsplit(url)
        if (parsed.scheme!='https' or parsed.hostname!=SOURCES[identifier][1] or parsed.port not in (None,443) or parsed.username or parsed.password
                or not title or len(title)>1000 or not stamp or len(stamp)>100 or len(body)>1024*1024):
            raise ValueError('Invalid official notice identity')
        if identifier in ('firebase-releases','cryptography-releases'):
            path='/firebase/firebase-tools/releases/tag/' if identifier=='firebase-releases' else '/pyca/cryptography/releases/tag/'
            if not parsed.path.startswith(path):raise ValueError('Unexpected vendor release link')
        if identifier=='firestore-releases' and parsed.path!='/firestore/docs/release-notes':
            raise ValueError('Unexpected Firestore release link')
        key=hashlib.sha256(url.encode()).hexdigest()
        if key in seen:raise ValueError('Duplicate official notice')
        seen.add(key)
        # Preserve a content fingerprint so an amended notice is not silently
        # treated as already reviewed. Do not republish entire upstream articles.
        digest=hashlib.sha256(json.dumps({'title':title,'url':url,'body':body},sort_keys=True).encode()).hexdigest()
        output.append({'id':key,'title':title,'url':url,'publishedAt':stamp,'contentSHA256':digest})
    return output


def compare(current, baseline):
    for rows in (current,baseline):
        if not isinstance(rows,list) or len(rows)>2000:
            raise ValueError('Invalid official notice history')
        if any(not isinstance(row,dict) or any(not isinstance(row.get(key),str) or not re.fullmatch('[a-f0-9]{64}',row[key])
               for key in ('id','contentSHA256')) for row in rows):
            raise ValueError('Invalid official notice fingerprint')
        if len({row['id'] for row in rows})!=len(rows):
            raise ValueError('Duplicate official notice history')
    prior={r['id']:r for r in baseline}
    observed={r['id']:r for r in current}
    changes=[row for key,row in observed.items() if key not in prior or row['contentSHA256']!=prior[key]['contentSHA256']]
    # Absence never resolves a notice. A completely rolled-over feed requires
    # explicit history review instead of assuming the latest window is complete.
    return {'changes':changes,'historyGap':bool(prior and not prior.keys()&observed.keys())}


def scan(root=ROOT,fetcher=fetch,article_fetcher=fetch_node_article):
    policy=json.loads((root/CONFIG).read_text())
    if policy.get('schemaVersion')!=1 or set(policy.get('sources',{}))!=set(SOURCES):
        raise ValueError('Official notice source coverage changed')
    result={'schemaVersion':1,'checkedAt':dt.datetime.now(dt.timezone.utc).isoformat(),'sources':[],'changes':[],'errors':[]}
    for identifier in SOURCES:
        if identifier=='firestore-releases':continue  # Product/cloud administration feed is outside tool monitoring.
        try:
            baseline=policy['sources'][identifier]
            if baseline.get('state') not in ('pending','reviewed'):
                raise ValueError('Unknown notice review state')
            # Notice cursors acknowledge content, not the entire source tree.
            # Artifact integrity and actual-version advisories are independent.
            current=entries(fetcher(identifier),identifier)
            watched = None
            if identifier == 'node-blog':
                try:
                    watched = watched_node_entry(current, root)
                    if watched is not None:
                        bind_article(watched, article_fetcher(root))
                except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
                    result['errors'].append('node-blog: required preannouncement article unavailable')
            delta=compare(current,baseline['entries'])
            if watched is not None and watched not in delta['changes']:
                delta['changes'].append(watched)  # Keep the active preannouncement visible in #183.
            result['sources'].append({'id':identifier,'checkedAt':result['checkedAt'],'observedItems':len(current),
                                      'reviewState':baseline['state'],'historyGap':delta['historyGap'],
                                      'observedDigest':hashlib.sha256(json.dumps(
                                          sorted((r['id'],r['contentSHA256']) for r in current)).encode()).hexdigest()})
            result['changes'].extend({'source':identifier,**row} for row in delta['changes'])
            if baseline['state']!='reviewed' or delta['historyGap']:
                result['errors'].append(identifier+': baseline/history review required')
        except (OSError,ValueError,KeyError,TypeError,http.client.HTTPException,ET.ParseError):
            result['errors'].append(identifier+': official feed unavailable')
    result['checksComplete']=not result['errors']
    # Initial captures are not accepted reviews, even if the feed is unchanged.
    # Keep a compact source-level review item instead of flooding an Issue with
    # every historical release entry. Exact initial fingerprints remain in policy.
    result['requiresNoticeReview']=bool(result['changes']) or any(
        r['reviewState']!='reviewed' or r['historyGap'] for r in result['sources'])
    return result
