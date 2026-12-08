import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == "posix", "requires the Unix installer")
class InstallFromSourceTests(unittest.TestCase):
    def test_installs_both_binaries_from_the_configured_target_directory(self):
        installer = Path(__file__).with_name("install.sh")
        for variable, relative in [
            ("CARGO_TARGET_DIR", False),
            ("CARGO_BUILD_TARGET_DIR", True),
        ]:
            with self.subTest(variable=variable), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                project = root / "source checkout"
                scripts = project / "scripts"
                scripts.mkdir(parents=True)
                shutil.copyfile(installer, scripts / installer.name)
                tools = root / "mock tools"
                tools.mkdir()
                for name, body in {
                    "rustc": "echo 'rustc 1.98.1'",
                    "cmake": "exit 0",
                    "cargo": r"""
target_dir=${CARGO_TARGET_DIR:-${CARGO_BUILD_TARGET_DIR:-target}}
while [ "$#" -gt 0 ]; do
    if [ "$1" = --target-dir ]; then
        target_dir=$2
        shift
    fi
    shift
done
mkdir -p "$target_dir/release"
for name in webrev webrev-tui; do
    printf '#!/bin/sh\necho "%s test"\n' "$name" > "$target_dir/release/$name"
done
""",
                }.items():
                    tool = tools / name
                    tool.write_text(f"#!/bin/sh\nset -eu\n{body}\n", encoding="utf-8")
                    tool.chmod(0o755)
                env = os.environ.copy()
                for key in ("CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR"):
                    env.pop(key, None)
                env["PATH"] = str(tools) + os.pathsep + os.defpath
                env[variable] = "build artifacts" if relative else str(root / "build artifacts")
                installed = root / "installed tools"
                result = subprocess.run(
                    ["sh", str(scripts / installer.name), "--install-dir", str(installed)],
                    cwd=root,
                    env=env,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue((installed / "webrev").is_file())
                self.assertTrue((installed / "webrev-tui").is_file())
                self.assertFalse((project / "target").exists())
