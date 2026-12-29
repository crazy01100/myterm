"""Synthetic offline responses. Keep real source inventory/receipt validation in tests."""
import importlib.util
import shutil
from pathlib import Path
from types import SimpleNamespace

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('rdp',ROOT/'scripts/security-rdp.py')
native=importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)


def copy_sources(root):
    shutil.copytree(ROOT/'Native/RDP',root/'Native/RDP',ignore=shutil.ignore_patterns('__pycache__'))
    (root/native.POLICY).parent.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(ROOT/native.POLICY,root/native.POLICY)


def with_rdp(report, *, scan_openssl=None):
    manifest,_=native.source()
    source=manifest['sources']['FreeRDP']
    def gh(path):
        if '/releases?' in path:
            return [dict(tag_name=source['tag'],published_at=report['checkedAt'],draft=False,prerelease=False,body='')]
        if '/git/ref/' in path:return {'object':{'type':'tag','sha':'a'*40}}
        if '/git/tags/' in path:return {'verification':{'verified':True},'object':{'sha':source['commit']},'tag':source['tag']}
        return []
    def notices(repo):
        return [{'ghsa_id':'GHSA-mv25-f4p2-5mxx','withdrawn_at':'2026-01-01'}] if repo=='FreeRDP/FreeRDP' else []
    vendor=SimpleNamespace(scan_openssl=scan_openssl or (lambda _:dict(findings=[],queriedAdvisories=1)))
    fixture=dict(checkedAt=report['checkedAt'],findings=[],upstreamReleases={},
                 observedEnvironment=report.get('observedEnvironment','ci'))
    native.scan(native.inventory(manifest),'current-source',fixture,{},gh,notices,None,vendor)
    if scan_openssl is not None:
        report['findings'].extend(fixture['findings'])
    report['rdpCoverage']=fixture['rdpCoverage']
    report['rdpCoverage']['current-source']['checkedAt']=report['checkedAt']
    return report
