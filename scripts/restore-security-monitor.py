#!/usr/bin/env python3
"""Retrieve only our prior JSON report; never extract artifact paths."""
import hashlib,io,json,os,subprocess,sys,zipfile,importlib.util
from pathlib import Path
repo=os.environ['GITHUB_REPOSITORY'];output=Path(sys.argv[1])
def api(path):return subprocess.check_output([str(Path(__file__).resolve().parent/'project-gh.sh'),'api',path],timeout=60)
artifacts=json.loads(api(f'repos/{repo}/actions/artifacts?name=security-monitor-state&per_page=10'))['artifacts']
metadata=json.loads(api(f'repos/{repo}'))
spec=importlib.util.spec_from_file_location('monitor_health',Path(__file__).with_name('security-monitor-health.py'))
health=importlib.util.module_from_spec(spec);spec.loader.exec_module(health)
items=[]
while artifacts:
 artifact=health.latest_artifact(artifacts)
 artifacts=[a for a in artifacts if a['id']!=artifact['id']]
 if artifact['expired']:continue
 run_id=artifact.get('workflow_run',{}).get('id')
 if not run_id or str(run_id)==os.environ.get('GITHUB_RUN_ID'):continue
 run=json.loads(api(f'repos/{repo}/actions/runs/{run_id}'))
 if (run.get('event') in ['schedule','workflow_dispatch']
     and run.get('head_branch')==metadata['default_branch']
     and run.get('head_repository',{}).get('id')==metadata['id']
     and run.get('path','').split('@')[0]=='.github/workflows/security-checks.yml'):
  if repo==health.REPOSITORY and (run.get('status')!='completed' or run.get('conclusion')!='success'):
   continue
  items.append(artifact)
  break
if items:
 blob=api(f'repos/{repo}/actions/artifacts/{items[0]["id"]}/zip')
 with zipfile.ZipFile(io.BytesIO(blob)) as archive:
  member=archive.getinfo('security-report.json')
  if member.file_size>8*1024*1024:raise ValueError('Previous report too large')
  report=json.loads(archive.read(member))
  report.pop('verifiedIssueBindings',None)
  report.pop('verifiedMonitorState',None)
  if 'monitorStateVersion' in report and report.get('trackingVersion')!=1:
   raise ValueError('Checkpoint without verified tracking')
  if repo==health.REPOSITORY and 'trackingVersion' in report:
   if (items[0].get('digest')!='sha256:'+hashlib.sha256(blob).hexdigest()
       or run['head_repository'].get('full_name')!=repo or run['head_branch']!='main'
       or run['id']!=run_id):
    raise ValueError('Untrusted prior monitor artifact')
   health.retained_report(blob, expected_run={'runId':run_id, 'runAttempt':run['run_attempt'],
                                               'headSHA':run['head_sha']}, restore=True)
   result=json.loads(archive.read('security-issues-result.json'))
   report['verifiedIssueBindings']=result['issueBindings']
   if 'monitorStateVersion' in report:
    report['verifiedMonitorState']=json.loads(archive.read('security-monitor-current.json'))
 output.parent.mkdir(parents=True,exist_ok=True);output.write_text(json.dumps(report))
else:print('No prior scheduled report; establishing a baseline.')
