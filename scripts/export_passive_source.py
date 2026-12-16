#!/usr/bin/env python3
"""Stage a standalone source workspace for the offline WebRev edition."""

import argparse
from pathlib import Path
import shutil
import tomllib

ROOT = Path(__file__).resolve().parent.parent
MEMBERS = ("webrev-core", "webrev-extract", "webrev-report", "webrev-passive")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    target = parser.parse_args().destination
    target.mkdir(parents=True, exist_ok=True)
    if any(target.iterdir()):
        parser.error("destination must be empty")

    dependencies = set()
    for name in MEMBERS:
        relative = Path("crates") / name
        manifest = tomllib.loads((ROOT / relative / "Cargo.toml").read_text(encoding="utf-8"))
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            dependencies.update(
                dep
                for dep, value in manifest.get(section, {}).items()
                if isinstance(value, dict) and value.get("workspace")
            )
        staged = target / relative
        staged.mkdir(parents=True)
        shutil.copyfile(ROOT / relative / "Cargo.toml", staged / "Cargo.toml")
        shutil.copytree(ROOT / relative / "src", staged / "src")

    root_manifest = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    package, _, deps = root_manifest.partition("[workspace.dependencies]\n")
    # Member crates inherit `[lints] workspace = true`; the exported
    # workspace must carry the same lint policy or Cargo refuses to load
    # their manifests.
    lints = ""
    if "[workspace.lints" in package:
        lints = "[workspace.lints" + package.split("[workspace.lints", 1)[1]
        lints = lints.split("\n[workspace.package]\n", 1)[0] + "\n\n"
    package = "[workspace.package]\n" + package.split("[workspace.package]\n", 1)[1]
    dep_lines = []
    for line in deps.split("\n[", 1)[0].splitlines():
        name, _, _ = line.partition("=")
        if name.strip() in dependencies:
            dep_lines.append(line)
    if len(dep_lines) != len(dependencies):
        raise SystemExit("could not resolve all workspace dependencies for the export")

    members = ", ".join(f'"crates/{name}"' for name in MEMBERS)
    manifest = f'[workspace]\nresolver = "2"\nmembers = [{members}]\n\n'
    manifest += lints + package + "[workspace.dependencies]\n" + "\n".join(dep_lines)
    manifest += '\n\n[profile.release]\nlto = "thin"\nstrip = true\n'
    (target / "Cargo.toml").write_text(manifest, encoding="utf-8")
    shutil.copyfile(ROOT / "Cargo.lock", target / "Cargo.lock")
    shutil.copyfile(ROOT / "LICENSE", target / "LICENSE")
    shutil.copyfile(ROOT / "docs/passive.md", target / "README.md")


if __name__ == "__main__":
    main()
