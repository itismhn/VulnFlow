"""Exercise releases in an isolated source tree; never change the working copy."""

import tempfile
import unittest
from pathlib import Path

from release import ROOT, VERSION_FILES, prepare_release, read_state


class ReleaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in (*VERSION_FILES, "CHANGELOG.md"):
            destination = self.root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text((ROOT / name).read_text(encoding="utf-8"), encoding="utf-8")

    def add_notes(self) -> None:
        path = self.root / "CHANGELOG.md"
        content = path.read_text(encoding="utf-8")
        path.write_text(
            content.replace("## [Unreleased]\n", "## [Unreleased]\n\n### Added\n- A new feature.\n", 1),
            encoding="utf-8",
        )

    def snapshot(self) -> dict[str, bytes]:
        return {name: (self.root / name).read_bytes() for name in (*VERSION_FILES, "CHANGELOG.md")}

    def test_check_is_read_only(self) -> None:
        before = self.snapshot()
        read_state(self.root)
        self.assertEqual(before, self.snapshot())

    def test_release_bumps_and_resets_components_and_preserves_history(self) -> None:
        current, _, history = read_state(self.root)
        major, minor, patch = map(int, current.split("."))
        expected = (f"{major}.{minor}.{patch + 1}", f"{major}.{minor + 1}.0", f"{major + 1}.0.0")
        for bump, target in zip(("patch", "minor", "major"), expected, strict=True):
            self.add_notes()
            self.assertEqual(target, prepare_release(self.root, bump))
            version, _, changelog = read_state(self.root)
            self.assertEqual(target, version)
            self.assertIn("## [Unreleased]\n\n## [" + target + "] - ", changelog)
            self.assertIn("- A new feature.", changelog)
            self.assertTrue(changelog.endswith(history[history.index(f"## [{current}]") :]))

    def test_empty_release_is_rejected_without_writes(self) -> None:
        # Clear notes even when future contributors run these tests with pending changes.
        path = self.root / "CHANGELOG.md"
        before, rest = path.read_text(encoding="utf-8").split("## [Unreleased]\n", 1)
        _, history = rest.split("\n## [", 1)
        path.write_text(before + "## [Unreleased]\n\n## [" + history, encoding="utf-8")
        snapshot = self.snapshot()
        with self.assertRaisesRegex(ValueError, "Add release notes"):
            prepare_release(self.root, "patch")
        self.assertEqual(snapshot, self.snapshot())

    def test_version_drift_is_rejected_without_writes(self) -> None:
        self.add_notes()
        path = self.root / "frontend/package.json"
        current, _, _ = read_state(self.root)
        content = path.read_text(encoding="utf-8").replace(f'"version": "{current}"', '"version": "999.0.0"')
        path.write_text(content, encoding="utf-8")
        snapshot = self.snapshot()
        with self.assertRaisesRegex(ValueError, "out of sync"):
            prepare_release(self.root, "minor")
        self.assertEqual(snapshot, self.snapshot())


if __name__ == "__main__":
    unittest.main()
