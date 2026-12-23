"""Synthetic calendar, publication and receipt checks. No network or clock changes."""
import copy
import datetime as dt
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_monitor_integration import ReadbackGitHub
from test_security_issues import ENV

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sync = load('sync-security-monitor-status')
calendar = sync.maintenance
state = sync.monitor_state
receipt = load('security-monitor-receipt')


def policy():
    return {'pythonVersion':'3.15.3', 'maintenance':{
        'branch':'3.15', 'pep':'0790', 'lastRegular':'2028-10-03',
        'securityThrough':'2031-10', 'reviewedOn':'2026-12-23', 'decision':'maintain'}}


class LifecycleTests(unittest.TestCase):
    def test_thresholds_and_catch_up(self):
        for day, stage in [('2028-04-05','regular'), ('2028-04-06','assess'), ('2028-07-04','assess'),
                           ('2028-07-05','plan'), ('2028-10-03','plan'), ('2028-10-04','security'),
                           ('2030-09-30','security'), ('2030-10-01','replacement'),
                           ('2031-04-01','migration'), ('2031-10-01','end'), ('2032-01-01','end')]:
            with self.subTest(day=day):
                item = calendar.evaluate(policy(), dt.date.fromisoformat(day))
                self.assertEqual(item['stage'], stage)
                self.assertNotIn('2031-10-01', calendar.section(item))
                self.assertIsNone(calendar.change(item, item))

    def test_quarter_and_security_month_boundaries(self):
        for day, due in [('2027-01-06',False), ('2027-01-07',True)]:
            item = calendar.evaluate(policy(), dt.date.fromisoformat(day))
            self.assertEqual(item['reviewDue'], due)
            self.assertEqual(bool(calendar.change(None, item)), due)
        row = policy()
        row['maintenance']['reviewedOn'] = '2028-11-21'
        self.assertEqual(calendar.evaluate(row,dt.date(2028,12,7))['reviewBy'], '2028-12-07')

    def test_explicit_followup_can_only_shorten_the_normal_window(self):
        data = policy()
        for value, expected in [('2026-12-27','2026-12-27'),('2028-01-01','2027-01-07')]:
            data['maintenance'].update(nextReview=value, decision='deferred')
            item = calendar.evaluate(data,dt.date(2026,12,29))
            self.assertEqual(item['reviewBy'],expected)
            self.assertEqual(item['reviewDue'],value=='2026-12-27')

    def test_unconfirmed_dates_and_changed_deadlines(self):
        day = dt.date(2027,1,1)
        before = calendar.evaluate(policy(),day)
        for last in ('2028-10-01','2028-10-07','unknown',None):
            row = policy()
            row['maintenance']['lastRegular'] = last
            new = calendar.evaluate(row,day)
            self.assertIsNotNone(calendar.change(before,new))
        for meta in (None,{}, {'branch':'3.14'}, {'branch':'3.15','pep':'0000'}):
            current = calendar.evaluate(dict(policy(),maintenance=meta),day)
            self.assertEqual(current['stage'],'unknown')
            self.assertTrue(current['reviewDue'])


class PublicationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root/'Config/Security/python-runtime.json'
        self.path.parent.mkdir(parents=True)
        self.path.with_name('vendor-notices.json').write_text('{"sources": {}}')
        self.report = dict(checkedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
                           scanStatus='complete', errors=[], toolchainCoverage={'checksComplete':True},
                           sourceReview={'sourceVerified':True,'grantsRiskException':False,
                                         'checkoutCommit':'b'*40,'policySHA256':'a'*64},
                           vendorNotices={'changes':[]}, coverageGaps=[],
                           runtimeAdvisories={'python':dict(status='complete',collector='python')})
        self.api = ReadbackGitHub()
        self.api.issues.append(dict(number=183,state='open',title='monitor',
            body=sync.render(sync.snapshot(self.report,self.root)),user={'login':'github-actions[bot]'}))
        self.select(policy())

    def select(self, data):
        self.path.write_text(json.dumps(data))
        self.report['runtimeAdvisories']['python']['sources'] = [
            dict(origin=o,version=data['pythonVersion']) for o in calendar.ORIGINS]
        self.report['pythonMaintenance'] = calendar.from_report(self.report,self.root)

    def publish(self):
        return sync.synchronize(self.report,self.api,apply=True,environ=ENV,root=self.root)

    def test_both_origins_required_and_taipei_date(self):
        latest = copy.deepcopy(self.report)
        latest['checkedAt'] = '2027-01-06T16:00:01+00:00'
        self.assertTrue(calendar.from_report(latest,self.root)['reviewDue'])
        latest['checkedAt'] = '2027-01-06T15:59:59+00:00'
        self.assertFalse(calendar.from_report(latest,self.root)['reviewDue'])
        latest['runtimeAdvisories']['python']['sources'][0]['version'] = '3.12.16'
        with self.assertRaises(ValueError):
            calendar.from_report(latest,self.root)

    def test_idempotence_history_and_no_risk_or_notice_changes(self):
        data = policy()
        data['maintenance']['reviewedOn'] = '2001-01-01'
        self.select(data)
        self.assertEqual(self.publish()['action'],'update')
        self.assertEqual(self.publish()['action'],'unchanged')
        self.assertEqual(len(self.api.comments),1)
        item = self.api.issues[0]
        saved = state.read_state(item['body'])
        self.assertEqual(saved['pythonMaintenance'],self.report['pythonMaintenance'])
        self.assertEqual(saved['notices'],[])
        self.assertNotIn('candidateKeys',saved)
        self.assertIn('工具維護提醒',item['body'])
        data['pythonVersion'] = '3.14.11'
        data['maintenance'].update(branch='3.14', pep='0745', lastRegular='2027-10-05', securityThrough='2030-10')
        self.select(data)
        self.report['scanStatus'] = 'failed'
        self.publish()
        self.assertEqual(state.read_state(item['body'])['pythonMaintenance'],saved['pythonMaintenance'])
        self.report['scanStatus'] = 'complete'
        self.publish()
        after = state.read_state(item['body'])
        self.assertEqual(after['pythonMaintenanceHistory'], [saved['pythonMaintenance']])
        self.assertEqual(after['pythonMaintenance']['branch'],'3.14')
        self.select(policy())
        self.publish()
        self.assertEqual(len(state.read_state(item['body'])['pythonMaintenanceHistory']),2)
        self.assertEqual(len(self.api.issues),1)

    def test_missing_aggregate_or_changed_projection_fails(self):
        self.api.issues[0]['state'] = 'closed'
        with self.assertRaises(ValueError):
            self.publish()
        self.api.issues[0]['state'] = 'open'
        self.report['pythonMaintenance']['branch'] = '3.14'
        with self.assertRaises(ValueError):
            self.publish()
        self.assertFalse(self.api.comments)

    def test_incomplete_current_projection_does_not_silently_replace_reminder(self):
        self.publish()
        before = copy.deepcopy(self.api.issues)
        self.report.pop('pythonMaintenance')
        with self.assertRaises(ValueError):
            sync.checked_maintenance(self.report,self.root)
        self.assertEqual(self.api.issues,before)

    def test_no_op_readback_cannot_succeed_on_stale_data(self):
        self.publish()
        request = self.api.request
        def stale(path, method='GET', payload=None):
            value = request(path,method,payload)
            if path=='issues/183' and method=='GET':
                value['body'] += 'changed'
            return value
        with patch.object(self.api,'request',side_effect=stale), self.assertRaises(ValueError):
            self.publish()

    def test_same_milestone_notifies_once_after_failed_write(self):
        row = policy()
        row['maintenance']['reviewedOn'] = '2000-01-01'
        self.select(row)
        self.api.fail_patch = True
        with self.assertRaises(RuntimeError):
            self.publish()
        self.api.fail_patch = False
        self.publish()
        self.assertEqual(self.publish()['action'], 'unchanged')
        self.assertEqual(len(self.api.comments), 1)
        self.assertIn('維護提醒', self.api.comments[0]['body'])

    def test_receipt_binds_reminder_and_preserves_legacy(self):
        self.report.update(trackingVersion=1,gateEvaluation={'purpose':'monitor'},findings=[],
                           riskTriage=dict(schemaVersion=1, grantsRiskException=False, rows=[],
                                           findingDigest=sync.triage.digest([])))
        env = {**ENV,'GITHUB_RUN_ID':'12','GITHUB_RUN_ATTEMPT':'1','GITHUB_SHA':'b'*40,
               'GITHUB_REPOSITORY':'crazy01100/myterm','SCAN_OUTCOME':'success',
               'NOTICE_ISSUES_OUTCOME':'success','RISK_ISSUES_OUTCOME':'success'}
        path = self.root/'security-report.json'
        for case in ('current','missing','mismatch','legacy'):
            r = copy.deepcopy(self.report)
            if case=='legacy':
                del r['pythonMaintenance']
            path.write_text(json.dumps(r))
            values = dict(runId=12,runAttempt=1,applied=True,candidateDigest=sync.triage.digest([]),
                          reportSHA256=hashlib.sha256(path.read_bytes()).hexdigest())
            notices = dict(values)
            if case in ('current','mismatch'):
                notices['maintenanceDigest'] = state.maintenance_digest(r) if case=='current' else 'a'*64
            path.with_name('security-monitor-status-result.json').write_text(json.dumps(notices))
            path.with_name('security-issues-result.json').write_text(json.dumps(dict(values,issueBindings={})))
            result = receipt.build(path,env)
            self.assertEqual(result['complete'], case in ('current','legacy'), case)
            if case=='current':
                self.assertEqual(result['maintenanceDigest'],notices['maintenanceDigest'])
