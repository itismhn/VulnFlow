"""Check release metadata or prepare a patch, minor, or major release (Python 3.12+)."""

import argparse
import re
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEMVER = r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
# app.__version__ is the runtime source; the other files mirror it for packaging.
VERSION_FILES = {
    "backend/app/__init__.py": r'^__version__ = "(?P<version>[^"]+)"$',
    "backend/pyproject.toml": r'\[project\]\nname = "vulnflow-api"\nversion = "(?P<version>[^"]+)"',
    "backend/uv.lock": r'name = "vulnflow-api"\nversion = "(?P<version>[^"]+)"',
    "frontend/package.json": r'^  "version": "(?P<version>[^"]+)",$',
}


def read_state(root: Path) -> tuple[str, dict[str, str], str]:
    contents = {}
    versions = {}
    for name, pattern in VERSION_FILES.items():
        contents[name] = (root / name).read_text(encoding="utf-8")
        matches = list(re.finditer(pattern, contents[name], re.MULTILINE))
        if len(matches) != 1 or not re.fullmatch(SEMVER, matches[0]["version"]):
            raise ValueError(f"Expected one stable MAJOR.MINOR.PATCH version in {name}")
        versions[name] = matches[0]["version"]
    if len(set(versions.values())) != 1:
        raise ValueError(f"Versions are out of sync: {versions}")
    current = versions["backend/app/__init__.py"]
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    if changelog.count("## [Unreleased]\n") != 1:
        raise ValueError("CHANGELOG.md must contain one ## [Unreleased] section")
    latest = re.search(r"^## \[(\d+\.\d+\.\d+)\]", changelog, re.MULTILINE)
    if latest is None or latest[1] != current:
        raise ValueError(f"The latest changelog release must be {current}")
    return current, contents, changelog


def prepare_release(root: Path, bump: str) -> str:
    current, contents, changelog = read_state(root)
    major, minor, patch = map(int, current.split("."))
    versions = {
        "patch": (major, minor, patch + 1),
        "minor": (major, minor + 1, 0),
        "major": (major + 1, 0, 0),
    }
    target = ".".join(map(str, versions[bump]))
    before, unreleased = changelog.split("## [Unreleased]\n", 1)
    notes, released = unreleased.split("\n## [", 1)
    if not re.search(r"^- \S", notes, re.MULTILINE):
        raise ValueError("Add release notes under ## [Unreleased] before preparing a release")

    # Validate and prepare every edit before writing any files.
    for name, pattern in VERSION_FILES.items():
        match = re.search(pattern, contents[name], re.MULTILINE)
        assert match is not None
        start, end = match.span("version")
        contents[name] = contents[name][:start] + target + contents[name][end:]
    contents["CHANGELOG.md"] = (
        f"{before}## [Unreleased]\n\n## [{target}] - {date.today().isoformat()}\n"
        f"{notes.rstrip()}\n\n## [{released}"
    )
    for name, content in contents.items():
        (root / name).write_text(content, encoding="utf-8")
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bump", nargs="?", choices=("patch", "minor", "major"))
    parser.add_argument("--check", action="store_true", help="check version consistency without changes")
    args = parser.parse_args()
    if args.check == bool(args.bump):
        parser.error("choose --check or one of patch, minor, major")
    try:
        if args.check:
            version, _, _ = read_state(ROOT)
            print(f"VulnFlow {version}: release metadata is in sync")
        else:
            version = prepare_release(ROOT, args.bump)
            print(f"Prepared VulnFlow {version}. Review the diff and run the project checks.")
            print(
                f"After committing the release, tag that commit: git tag -a v{version} -m 'VulnFlow {version}'"
            )
    except (ValueError, OSError) as exc:
        parser.exit(1, f"Release error: {exc}\n")


if __name__ == "__main__":
    main()
