"""SwiftPM output and resource contracts. No builds, network or system changes."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / 'scripts/swift-build-common.sh'


@unittest.skipUnless(shutil.which('zsh'), 'MyTerm build scripts require zsh')
class SwiftBuildTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='MyTerm swift 輸出 ')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.scratch = self.root / '.build'
        self.products = self.scratch / 'custom driver' / 'Debug'
        self.products.mkdir(parents=True)

    def invoke(self, command, *args, ok=True):
        result = subprocess.run(
            ['zsh', '-efuc', 'set -o pipefail; source "$1"; shift; ' + command,
             'check', str(HELPER), *map(str, args)],
            cwd=self.root, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode == 0, ok, result.stderr or result.stdout)
        return result.stdout.splitlines()

    def test_product_directory_is_exact_and_contained(self):
        (self.scratch / 'arm64-apple-macosx' / 'debug').mkdir(parents=True)
        probe = 'myterm_product_directory "$1" "$2"'
        self.assertEqual(self.invoke(probe, self.scratch, self.products), [str(self.products)])
        redirected = self.scratch / 'external'
        external = self.root / '.build-other'
        external.mkdir()
        redirected.symlink_to(external)
        for invalid in ('', 'custom driver', self.scratch, external, redirected,
                        self.scratch / 'missing', f'{self.products}\n{self.products}'):
            with self.subTest(invalid=str(invalid)):
                self.invoke(probe, self.scratch, invalid, ok=False)

    def test_driver_layouts_do_not_mix(self):
        link = 'myterm_test_link_args "$1" SwiftTerm; print -rl -- "${myterm_link_args[@]}"'
        module = self.products / 'SwiftTerm.swiftmodule'
        module.mkdir()
        self.invoke(link, self.products, ok=False)
        obj = self.products / 'SwiftTerm.o'
        obj.touch()
        self.assertEqual(self.invoke(link, self.products), ['-I', str(self.products), str(obj)])
        legacy = self.products / 'Modules'
        legacy.mkdir()
        (legacy / module.name).touch()
        self.invoke(link, self.products, ok=False)
        module.rmdir()
        obj.unlink()
        self.invoke(link, self.products, ok=False)
        obj = self.products / 'SwiftTerm.build' / 'renderer.o'
        obj.parent.mkdir()
        obj.touch()
        self.assertEqual(self.invoke(link, self.products), ['-I', str(legacy), str(obj)])

    def test_sodium_requires_bridge_headers_and_archive(self):
        probe = 'myterm_test_link_args "$1" Sodium'
        (self.products / 'Sodium.swiftmodule').mkdir()
        for name in ('Sodium.o', '_Clibsodium.o', 'libsodium.a', 'include/Clibsodium/module.modulemap'):
            self.invoke(probe, self.products, ok=False)
            item = self.products / name
            item.parent.mkdir(parents=True, exist_ok=True)
            item.touch()
        self.invoke(probe, self.products)


class ShaderTests(unittest.TestCase):
    def test_shader_is_unique_and_unchanged(self):
        temp = tempfile.TemporaryDirectory(prefix='MyTerm shader 資源 ')
        self.addCleanup(temp.cleanup)
        probe = ROOT / 'scripts/verify-packaged-resources.sh'

        def check(ok=True):
            result = subprocess.run([str(probe), '--swiftterm-bundle', str(bundle)],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode == 0, ok, result.stderr)

        bundle = Path(temp.name) / 'SwiftTerm_SwiftTerm.bundle'
        source = ROOT / 'Vendor/SwiftTerm/Sources/SwiftTerm/Apple/Metal/Shaders.metal'
        nested = bundle / 'Contents/Resources/Shaders.metal'
        nested.parent.mkdir(parents=True)
        check(ok=False)
        nested.write_text('stale')
        check(ok=False)
        shutil.copyfile(source, nested)
        check()
        shadow = nested.with_name('default.metallib')
        shadow.touch()
        check(ok=False)
        shadow.unlink()
        flat = bundle / source.name
        shutil.copyfile(source, flat)
        check(ok=False)
        nested.unlink()
        check()
        flat.unlink()
        flat.symlink_to(source)
        check(ok=False)


if __name__ == '__main__':
    unittest.main()
