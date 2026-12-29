"""Exercise the real release safety script in disposable source and app trees."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / 'scripts/check-release-safety.sh'
# Construct inert test data without placing a marker in the source tree.
MARKER = '-----BEGIN ' + 'PRIVATE KEY-----'


@unittest.skipUnless(Path('/bin/zsh').is_file(), 'Release script requires zsh')
class ReleaseSafetyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.root = self.home / 'Source tree'
        self.script = self.root / 'scripts' / SCRIPT.name
        self.script.parent.mkdir(parents=True)
        shutil.copy2(SCRIPT, self.script)
        self.swift = self.root / 'Sources/MySSHClient/Main.swift'
        self.swift.parent.mkdir(parents=True)
        self.swift.write_text('let bundle = Bundle.main\n')
        (self.root / '.gitignore').write_text('/Config/Local/\n/Exports/\n/build/\n')
        self.env = dict(HOME=str(self.home), PATH='/usr/bin:/bin', LC_ALL='C')

    def git(self, *args):
        subprocess.run(['/usr/bin/git', *args], cwd=self.root, env=self.env,
                       check=True, capture_output=True, timeout=10)

    def scan(self, *args, blocked=False):
        result = subprocess.run(['/bin/zsh', '-f', self.script, *args], cwd=self.home,
                                env=self.env, text=True, capture_output=True, timeout=15)
        output = result.stdout + result.stderr
        self.assertNotIn(MARKER, output)
        self.assertNotIn('fixture-private-value', output)
        if blocked:
            self.assertNotEqual(result.returncode, 0, output)
            self.assertNotIn('Release safety check passed.', output)
        else:
            self.assertEqual(result.returncode, 0, output)
            self.assertIn('Checked 1 Swift sources', output)
            self.assertIn('source candidates for credential patterns', output)
            self.assertIn('Release safety check passed.', output)
        return output

    def test_git_tracked_untracked_and_ignored_files(self):
        self.git('init', '-q')
        self.git('add', '.')
        local = self.root / 'Config/Local'
        local.mkdir(parents=True)
        (local / 'private.txt').write_text(MARKER)
        self.scan()
        for name in ('-', '-n', 'name with spaces\nsecond line', '.hidden'):
            with self.subTest(name=name):
                path = self.root / name
                path.write_bytes(b'\0' + MARKER.encode())
                self.scan(blocked=True)
                path.unlink()
        self.git('add', '-f', 'Config/Local/private.txt')
        self.scan(blocked=True)

    def test_exported_source_keeps_exclusions_and_checks_later_batches(self):
        for name in ('Config/Local', 'Exports', '.build-local', 'build', 'node_modules'):
            directory = self.root / name
            directory.mkdir(parents=True)
            (directory / 'ignored.txt').write_text(MARKER)
        (self.root / 'ignored.zip').write_text(MARKER)
        for i in range(130):
            (self.root / str(i)).write_text('clean')
        self.assertIn('Checked 133 source candidates', self.scan())
        (self.root / '.hidden').write_text(MARKER)
        self.scan(blocked=True)

    def test_swift_match_does_not_print_the_source_line(self):
        self.swift.write_text('let bundle = Bundle.module // fixture-private-value\n')
        self.scan(blocked=True)
        self.swift.unlink()
        self.scan(blocked=True)

    def test_missing_tracked_input_or_redirected_candidate_blocks(self):
        self.git('init', '-q')
        candidate = self.root / 'tracked'
        candidate.touch()
        self.git('add', 'tracked')
        candidate.unlink()
        self.scan(blocked=True)
        candidate.symlink_to(self.swift)
        self.scan(blocked=True)

    def test_missing_or_failing_grep_blocks_without_printing_contents(self):
        self.git('init', '-q')
        for binary in ('/missing/grep', self.home / 'broken-grep'):
            if isinstance(binary, Path):
                binary.write_text('#!/bin/sh\nexit 2\n')
                binary.chmod(0o700)
            self.script.write_text(SCRIPT.read_text().replace('/usr/bin/grep', str(binary)))
            self.assertIn('Source scan failed', self.scan(blocked=True))

    def test_partial_git_listing_is_not_a_clean_scan(self):
        self.git('init', '-q')
        git = self.home / 'partial-git'
        self.script.write_text(SCRIPT.read_text().replace('/usr/bin/git', str(git)))
        for end in ('exit 2', 'printf "truncated"; exit 0'):
            git.write_text('#!/bin/sh\nif [ "$1" = ls-files ]; then\n'
                           '  printf "Sources/MySSHClient/Main.swift\\0"\n'
                           f'  {end}\nfi\nexec /usr/bin/git "$@"\n')
            git.chmod(0o700)
            self.assertIn('Credential scan failed', self.scan(blocked=True))

    def test_app_contents_and_traversal_failure_block(self):
        app = self.home / 'Test App.app'
        app.mkdir()
        self.scan('--app', app)
        alias = self.home / 'Redirected.app'
        alias.symlink_to(app, target_is_directory=True)
        self.scan('--app', alias, blocked=True)
        for name in ('Contents/secret.p12', 'Config/Local/data', 'Exports/data'):
            path = app / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
            self.scan('--app', app, blocked=True)
            path.unlink()
        self.script.write_text(SCRIPT.read_text().replace('/usr/bin/find "$target_app"',
                                                          '/missing/find "$target_app"'))
        self.assertIn('Could not inspect', self.scan('--app', app, blocked=True))
