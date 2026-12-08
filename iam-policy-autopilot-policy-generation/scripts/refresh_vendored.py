#!/usr/bin/env python3
"""
Refresh the files in resources/config/vendored/ from the pinned git submodules.

Copies each vendored file verbatim from its submodule checkout, then records the
submodule's commit and tag in PROVENANCE.md and, for terraform-provider-aws, in the
TERRAFORM_PROVIDER_COMMIT / TERRAFORM_PROVIDER_TAG constants in build.rs.

The expected SHA-256 of CodegenNamingUtils.java in build.rs is deliberately left
alone: if the Java file changed, the next build fails so that someone reviews the
Rust port in src/extraction/java/matchers/naming.rs before updating the hash.

Run by .github/workflows/weekly_submodule_update.yml after the submodules are
bumped. Can also be run by hand after a manual submodule bump.

Usage:
    python3 scripts/refresh_vendored.py
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

CRATE_ROOT = Path(__file__).resolve().parent.parent
VENDORED_DIR = CRATE_ROOT / "resources/config/vendored"
PROVENANCE = VENDORED_DIR / "PROVENANCE.md"
BUILD_RS = CRATE_ROOT / "build.rs"

# (vendored file name, submodule path, path of the file inside the submodule)
VENDORED_FILES = [
    (
        "CodegenNamingUtils.java",
        CRATE_ROOT / "resources/config/sdks/aws-sdk-java-v2",
        "utils/src/main/java/software/amazon/awssdk/utils/internal/CodegenNamingUtils.java",
    ),
    (
        "names_data.hcl",
        CRATE_ROOT / "resources/config/terraform/terraform-provider-aws",
        "names/data/names_data.hcl",
    ),
]


def git(submodule: Path, *args: str) -> str | None:
    result = subprocess.run(
        ["git", "-C", str(submodule), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout.strip() if result.returncode == 0 else None


def update_provenance_row(text: str, name: str, commit: str, tag: str | None) -> str:
    pattern = re.compile(
        rf"^(\| `{re.escape(name)}` \| [^|]+\| )`[0-9a-f]+` \| [^|]+ \|$", re.MULTILINE
    )
    tag_cell = f"`{tag}`" if tag else "—"
    new_text, count = pattern.subn(rf"\g<1>`{commit}` | {tag_cell} |", text)
    if count != 1:
        sys.exit(f"Could not find the {name} row in {PROVENANCE}")
    return new_text


def update_const(text: str, name: str, value: str) -> str:
    pattern = re.compile(rf'^(const {name}: &str = )"[^"]*";$', re.MULTILINE)
    new_text, count = pattern.subn(rf'\g<1>"{value}";', text)
    if count != 1:
        sys.exit(f"Could not find const {name} in {BUILD_RS}")
    return new_text


def main() -> None:
    provenance = PROVENANCE.read_text()
    build_rs = BUILD_RS.read_text()

    for name, submodule, rel_path in VENDORED_FILES:
        source = submodule / rel_path
        if not source.is_file():
            sys.exit(f"{source} not found; run `git submodule update --init` first")
        commit = git(submodule, "rev-parse", "HEAD")
        if commit is None:
            sys.exit(f"Could not read the commit of {submodule}")
        tag = git(submodule, "describe", "--tags", "--exact-match")

        destination = VENDORED_DIR / name
        changed = (
            not destination.exists() or destination.read_bytes() != source.read_bytes()
        )
        shutil.copyfile(source, destination)
        provenance = update_provenance_row(provenance, name, commit, tag)
        print(f"{name}: {commit} ({tag or 'no tag'}){' changed' if changed else ''}")

        if name == "names_data.hcl":
            if tag is None:
                sys.exit(f"{submodule} is not checked out at a tag")
            build_rs = update_const(build_rs, "TERRAFORM_PROVIDER_COMMIT", commit)
            build_rs = update_const(build_rs, "TERRAFORM_PROVIDER_TAG", tag)

    PROVENANCE.write_text(provenance)
    BUILD_RS.write_text(build_rs)


if __name__ == "__main__":
    main()
