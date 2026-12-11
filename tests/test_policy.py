import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from plane import capture_plane


class CapturePolicyTests(unittest.TestCase):
    def setUp(self):
        # Model ordinary traversable project directories regardless of the runner's
        # umask. Private-directory cases set their restriction explicitly.
        self.addCleanup(os.umask, os.umask(0o022))
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name).resolve()
        self.root = self.scratch / "project"
        self.root.mkdir()
        self.root.chmod(0o755)
        self.output = self.scratch / "files.tar"

        # Scratch Git must not inherit an index, work tree, excludes, or hooks.
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(HOME=str(self.scratch), XDG_CONFIG_HOME=str(self.scratch / "config"),
                   GIT_CONFIG_NOSYSTEM="1", GIT_CEILING_DIRECTORIES=str(self.scratch))
        isolation = patch.dict(os.environ, env, clear=True)
        isolation.start()
        self.addCleanup(isolation.stop)

    def put(self, path, data, mode=0o644):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)
        return path

    def git(self, *args, cwd=None):
        subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@invalid",
                        *args], cwd=cwd or self.root, check=True, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE)

    def capture_project(self):
        capture_plane(self.root, [], self.output)
        return tarfile.open(self.output, "r:")

    def assert_leaf_names(self, archive, expected):
        # Directories may be implicit, but even an empty unrelated directory leaks a name.
        parents = {str(p) for name in expected for p in Path(name).parents}
        for m in archive.getmembers():
            if m.isdir():
                self.assertIn(m.name, parents)
        self.assertCountEqual([m.name for m in archive if not m.isdir()], expected)

    def member_bytes(self, archive, name):
        member = archive.getmember(name)
        self.assertTrue(member.isfile(), name)
        with archive.extractfile(member) as data:
            return data.read()

    def test_git_records_working_bytes_and_leaves_real_index_unchanged(self):
        self.git("init", "-q")
        modified = self.put(self.root / "changed.bin", b"\x00committed\xff")
        deleted = self.put(self.root / "deleted.bin", b"\x00removed\xff")
        self.put(self.root / "tracked.skip", b"tracked despite later ignore\x00")
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        self.put(modified, b"\x00staged\x80")
        self.git("add", "changed.bin")
        current = b"\xffworking\x00tree\x80"
        new = b"\x00\x01new file\xfe\xff"
        self.put(modified, current)
        deleted.unlink()
        self.put(self.root / "new file.bin", new)
        ignore = b"*.skip\n!kept.skip\n"
        self.put(self.root / ".gitignore", ignore)
        self.put(self.root / "drop.skip", b"ignored")
        self.put(self.root / "kept.skip", b"negation wins")
        index = self.root / ".git" / "index"
        before = index.read_bytes()

        with self.capture_project() as archive:
            expected = {"project/changed.bin": current, "project/new file.bin": new,
                        "project/.gitignore": ignore, "project/kept.skip": b"negation wins",
                        "project/tracked.skip": b"tracked despite later ignore\x00"}
            self.assert_leaf_names(archive, [*expected, "selection.json"])
            for name, data in expected.items():
                self.assertEqual(self.member_bytes(archive, name), data)
        self.assertEqual(index.read_bytes(), before)

    def test_non_git_binding_honors_nested_ignore_and_negation(self):
        self.put(self.root / ".gitignore", b"*.scratch\n")
        self.put(self.root / "ignored.scratch", b"not selected")
        self.put(self.root / "sub/.gitignore", b"!published.scratch\n")
        self.put(self.root / "sub/private.scratch", b"not selected")
        self.put(self.root / "sub/published.scratch", b"\x00published\xfa")
        with self.capture_project() as archive:
            self.assert_leaf_names(archive, ["project/.gitignore", "project/sub/.gitignore",
                                             "project/sub/published.scratch", "selection.json"])
            self.assertEqual(self.member_bytes(archive, "project/sub/published.scratch"),
                             b"\x00published\xfa")
        self.assertFalse((self.root / ".git").exists())

    def test_links_preserve_literal_target_but_cannot_cross_root(self):
        self.git("init", "-q")
        target = self.put(self.root / "assets/frame.bin", b"\x00frame\xff")
        outside = self.put(self.scratch / "outside/private.bin", b"outside")
        links = self.root / "links"
        links.mkdir()
        literal = "../assets/./frame.bin"
        (links / "safe").symlink_to(literal)
        dangling = "../assets/future.bin"
        (links / "dangling").symlink_to(dangling)
        (links / "relative-escape").symlink_to("../../outside/private.bin")
        (links / "absolute").symlink_to(target)
        (self.root / "pivot").symlink_to(outside.parent, target_is_directory=True)
        (links / "through-pivot").symlink_to("../pivot/private.bin")
        self.put(self.root / ".gitignore", b"/hidden-pivot\n")
        (self.root / "hidden-pivot").symlink_to(outside.parent, target_is_directory=True)
        (links / "ignored-ancestor").symlink_to("../hidden-pivot/private.bin")
        (links / "missing-outside").symlink_to("../hidden-pivot/future.bin")
        with self.capture_project() as archive:
            self.assert_leaf_names(archive, ["project/.gitignore", "project/assets/frame.bin",
                                             "project/links/safe", "project/links/dangling", "selection.json"])
            for name, value in [("safe", literal), ("dangling", dangling)]:
                link = archive.getmember(f"project/links/{name}")
                self.assertTrue(link.issym())
                self.assertEqual(link.linkname, value)
                self.assertEqual(link.size, 0)

    def test_cache_and_nested_checkout_boundaries_override_outer_tracking(self):
        self.git("init", "-q")
        for dirname in ("node_modules", ".venv", "venv", "__pycache__", "dist", "build",
                        "target", ".next", ".cache"):
            self.put(self.root / "src" / dirname / "cached.bin", b"tracked cache")
        nested = self.root / "vendor/inner"
        worktree = self.root / "vendor/separate"
        for path in (nested, worktree):
            self.put(path / "payload.bin", b"tracked by outer repo")
        self.put(self.root / "src/rebuild/input.bin", b"neighbor")
        self.git("add", "-f", ".")
        self.git("init", "-q", cwd=nested)
        self.git("init", "-q", "--separate-git-dir", str(self.scratch / "metadata"), cwd=worktree)
        with self.capture_project() as archive:
            self.assert_leaf_names(archive, ["project/src/rebuild/input.bin", "selection.json"])

    def test_confidential_names_and_restrictive_modes_override_tracking(self):
        self.git("init", "-q")
        for name in (".env", "sub/.env.staging", "cert.pem", "keys/a.key", "my-secret.json",
                     "api-credentials.txt", "config/.env.d/note", "old-secret-store/readme",
                     "credentials.d/value"):
            self.put(self.root / name, b"do not archive")
        for mode in (0o600, 0o640, 0o700):
            self.put(self.root / f"private-{mode:o}.bin", b"not public", mode)
        script = self.put(self.root / "run.sh", b"#!/bin/sh\nexit 0\n", 0o755)
        self.put(self.root / "notes.txt", b"published", 0o644)
        self.put(self.root / "license.txt", b"published read-only", 0o444)
        self.git("add", "-f", ".")
        with self.capture_project() as archive:
            self.assert_leaf_names(archive, ["project/run.sh", "project/notes.txt", "project/license.txt",
                                             "selection.json"])
            self.assertEqual(self.member_bytes(archive, "project/license.txt"), b"published read-only")
            self.assertEqual(archive.getmember("project/license.txt").mode & 0o7777, 0o444)
            self.assertEqual(archive.getmember("project/run.sh").mode & 0o7777, 0o755)
            self.assertEqual(archive.getmember("project/notes.txt").mode & 0o7777, 0o644)
            self.assertEqual(self.member_bytes(archive, "project/run.sh"), script.read_bytes())
        for mode in (0o600, 0o640, 0o700):
            self.assertEqual((self.root / f"private-{mode:o}.bin").stat().st_mode & 0o7777, mode)

    def test_binding_inside_forbidden_component_is_rejected(self):
        self.git("init", "-q")
        for blocked in (".cache", ".git", "credentials.d"):
            with self.subTest(blocked=blocked):
                subtree = self.root / blocked / "nested"
                self.put(subtree / "innocent.bin", b"forbidden by ancestor")
                with self.assertRaises((RuntimeError, ValueError, OSError)):
                    capture_plane(subtree, [], self.scratch / f"failed-{blocked}.tar")

    def test_subtree_binding_uses_parent_git_rules_without_capturing_siblings(self):
        self.git("init", "-q")
        subtree = self.root / "module"
        self.put(subtree / "tracked.skip", b"inside tracked file")
        self.put(self.root / "neighbor/tracked.skip", b"outside tracked file")
        self.git("add", ".")
        self.put(self.root / ".gitignore", b"*.skip\n!/module/keep.skip\n")
        self.put(subtree / "ignore.skip", b"ignored by parent rules")
        self.put(subtree / "keep.skip", b"negated inside file")
        self.put(self.root / "neighbor/visible.bin", b"outside untracked file")

        capture_plane(subtree, [], self.output)
        with tarfile.open(self.output, "r:") as archive:
            self.assert_leaf_names(archive, ["project/tracked.skip", "project/keep.skip", "selection.json"])
            self.assertEqual(self.member_bytes(archive, "project/tracked.skip"), b"inside tracked file")
            self.assertEqual(self.member_bytes(archive, "project/keep.skip"), b"negated inside file")
            selection = json.loads(self.member_bytes(archive, "selection.json"))
            self.assertEqual(selection["project_root"], str(subtree))
            self.assertEqual(selection["artifacts"], [])

    def test_limit_keeps_exactly_ten_mib_and_reports_larger_path_and_bytes(self):
        limit = 10 * 1024 * 1024
        for name, size in [("at.bin", limit), ("above.bin", limit + 1)]:
            path = self.put(self.root / "data" / name, b"\xfe")
            with path.open("r+b") as f:
                f.seek(size - 1)
                f.write(b"\xa5")
        with self.capture_project() as archive:
            self.assert_leaf_names(archive, ["project/data/at.bin", "selection.json"])
            at = archive.getmember("project/data/at.bin")
            self.assertTrue(at.isfile())
            self.assertEqual(at.size, limit)
            with archive.extractfile(at) as f:
                self.assertEqual(f.read(1), b"\xfe")
                f.seek(limit - 1)
                self.assertEqual(f.read(), b"\xa5")
            skipped = json.loads(self.member_bytes(archive, "selection.json"))["skipped_large_files"]
            self.assertIsInstance(skipped, list)
            self.assertEqual(len(skipped), 1)
            self.assertEqual(skipped[0]["path"], "data/above.bin")
            self.assertEqual(skipped[0]["bytes"], limit + 1)

    def test_rootless_capture_is_limited_to_exact_pins_not_cwd_or_siblings(self):
        self.root.chmod(0o700)
        self.git("init", "-q")
        self.put(self.root / "ambient.bin", b"must not capture cwd")
        self.put(self.root / "input.bin", b"wrong locator, same basename")
        data = b"\x00pinned artifact\xff"
        source = self.put(self.scratch / "registered/input.bin", data, 0o600)
        self.put(source.with_name("sibling.bin"), b"must not scan siblings")
        pin = {"path": str(source), "name": "release.bin", "sha256": hashlib.sha256(data).hexdigest()}
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(self.root)
        for pins in ([], [pin]):
            with self.subTest(pinned=bool(pins)):
                archive_path = self.scratch / f"rootless-{len(pins)}.tar"
                capture_plane(None, pins, archive_path)
                with tarfile.open(archive_path, "r:") as archive:
                    expected = ["artifacts/release.bin"] if pins else []
                    self.assert_leaf_names(archive, [*expected, "selection.json"])
                    selection = json.loads(self.member_bytes(archive, "selection.json"))
                    self.assertEqual(selection["skipped_large_files"], [])
                    self.assertIsNone(selection["project_root"])
                    self.assertEqual(selection["artifacts"], pins)
                    self.assertEqual(archive.getmember("selection.json").mode & 0o777, 0o600)
                    if pins:
                        self.assertEqual(self.member_bytes(archive, expected[0]), data)
                        self.assertEqual(archive.getmember(expected[0]).mode & 0o7777, 0o600)

    def test_invalid_artifact_fails_capture_instead_of_silently_omitting_it(self):
        data = b"pinned bytes"
        source = self.put(self.scratch / "inputs/source.bin", data)
        alias = source.with_name("alias.bin")
        alias.symlink_to(source)
        pin = {"path": str(source), "name": "item.bin", "sha256": hashlib.sha256(data).hexdigest()}
        for label, change in [("hash", {"sha256": "0" * 64}),
                              ("missing", {"path": str(source.with_name("missing.bin"))}),
                              ("symlink", {"path": str(alias)}),
                              ("directory", {"path": str(source.parent)}),
                              ("unsafe-name", {"name": "../escaped.bin"})]:
            with self.subTest(label=label), self.assertRaises((RuntimeError, ValueError, OSError)):
                capture_plane(None, [{**pin, **change}], self.scratch / f"failed-{label}.tar")
