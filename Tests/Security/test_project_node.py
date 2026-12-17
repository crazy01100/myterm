import os
import platform
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
LAUNCHER = ROOT/'scripts/project-node.sh'

class ProjectNodeTests(unittest.TestCase):
    def test_selected_lts_preserves_arguments_and_exit(self):
        result = subprocess.run([str(LAUNCHER),'-e','console.log(process.versions.node); console.log(process.argv[1]); process.exit(7)','space 中文'],capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,7,result.stderr)
        lines=result.stdout.splitlines()
        self.assertTrue(lines[0].startswith('24.'))
        self.assertEqual(lines[1],'space 中文')

    def test_invalid_override_does_not_fall_back(self):
        env={**os.environ,'MYTERM_NODE':'/nonexistent/myterm-test-node'}
        result=subprocess.run([str(LAUNCHER),'-e','console.log("must not execute")'],env=env,capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,69)
        self.assertEqual(result.stdout,'')
        self.assertIn('MYTERM_NODE',result.stderr)


class ProjectNodeFallbackTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='myterm node ')
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.launcher = root / 'scripts/project-node.sh'
        self.launcher.parent.mkdir()
        shutil.copy2(LAUNCHER, self.launcher)
        self.managed = root / '.build/node-runtime/bin/node'
        self.managed.parent.mkdir(parents=True)
        self.first, self.second = root / 'first', root / 'second'
        self.first.mkdir()
        self.second.mkdir()
        # Keep the fixture independent of any Node installations on the host.
        (self.first / 'dirname').symlink_to(shutil.which('dirname'))
        self.env = dict(os.environ, PATH=os.pathsep.join(map(str, (self.first, self.second))))
        self.env.pop('MYTERM_NODE', None)
        self.node = Path(subprocess.check_output(
            [LAUNCHER, '-p', 'process.execPath'], text=True, timeout=10).strip())

    def probe(self, **extra):
        return subprocess.run([self.launcher, '-p', 'process.env.PATH.split(":")[0]'],
                              env={**self.env, **extra}, text=True, capture_output=True, timeout=10)

    def test_explicit_then_managed_then_path(self):
        (self.first / 'node').symlink_to(self.node)
        self.managed.symlink_to(self.node)
        self.assertEqual(self.probe().stdout.strip(), str(self.managed.parent))
        self.assertEqual(self.probe(MYTERM_NODE='node').stdout.strip(), str(self.first))
        self.managed.unlink()
        self.assertEqual(self.probe().stdout.strip(), str(self.first))

    def test_no_usable_node_does_not_use_an_unlisted_installation(self):
        self.assertEqual(self.probe().returncode, 69)

    def test_npm_still_requires_the_exact_reviewed_node_version(self):
        self.managed.symlink_to(self.node)
        policy = self.launcher.parents[1] / 'Config/Security/node-tools.json'
        policy.parent.mkdir(parents=True)
        policy.write_text('{"nodeVersion":"24.0.0-test"}')
        result = subprocess.run([self.launcher, '--npm', '--version'], env=self.env,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 69)
        self.assertIn('reviewed npm toolchain', result.stderr)

    @unittest.skipUnless(platform.system() == 'Darwin' and platform.machine() == 'arm64',
                         'Requires Apple Silicon')
    def test_unverified_launcher_is_not_executed_for_a_version_probe(self):
        shim = self.first / 'node'
        shim.write_text('#!/bin/sh\n: > "$0.started"\n')
        shim.chmod(0o755)
        (self.second / 'node').symlink_to(self.node)
        self.assertEqual(self.probe().stdout.strip(), str(self.second))
        self.assertFalse((self.first / 'node.started').exists())

    @unittest.skipUnless(platform.system() == 'Darwin' and platform.machine() == 'arm64',
                         'Requires Apple Silicon')
    def test_intel_only_binary_is_skipped_and_explicit_selection_fails(self):
        intel = self.first / 'node'
        subprocess.run(['/usr/bin/lipo', '/usr/bin/true', '-thin', 'x86_64',
                        '-output', intel], check=True, timeout=10)
        intel.chmod(0o755)
        (self.second / 'node').symlink_to(self.node)
        self.assertEqual(self.probe().stdout.strip(), str(self.second))
        self.managed.symlink_to(self.node)
        rejected = self.probe(MYTERM_NODE=str(intel))
        self.assertEqual(rejected.returncode, 69)
        self.assertIn('arm64', rejected.stderr)

if __name__=='__main__':unittest.main()
