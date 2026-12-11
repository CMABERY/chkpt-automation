import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from plane import bind_root, capture_plane


class RootBindingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.base / 'work'
        self.root.mkdir(mode=0o700)
        self.output = self.base / 'files.tar'
        self.home = self.base / 'home'
        self.home.mkdir()
        self.xdg = self.home / '.config'
        env = patch.dict(os.environ, {'HOME': str(self.home), 'XDG_CONFIG_HOME': str(self.xdg),
                                      'PATH': os.defpath, 'GIT_CONFIG_NOSYSTEM': '1'}, clear=True)
        env.start()
        self.addCleanup(env.stop)

    def git(self, *args):
        subprocess.run(['git', *args], check=True, cwd=self.root, capture_output=True)

    def put(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'test file')
        path.chmod(0o644)
        return path

    def members(self, binding):
        capture_plane(self.root, [], self.output, binding=binding)
        with tarfile.open(self.output) as archive:
            return set(archive.getnames())

    def rejected(self, binding):
        with self.assertRaises((RuntimeError, ValueError, OSError)):
            capture_plane(self.root, [], self.output, binding=binding)
        self.assertFalse(self.output.exists())

    def test_enrollment_rejects_symlinked_ancestor(self):
        alias = self.base / 'alias'
        alias.symlink_to(self.base, target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            bind_root(alias / 'work')

    def test_replaced_root_and_plain_to_git_do_not_reuse_enrollment(self):
        binding = bind_root(self.root)
        self.root.rename(self.base / 'original')
        self.root.mkdir()
        self.rejected(binding)
        new_binding = bind_root(self.root)
        self.git('init', '-q')
        self.rejected(new_binding)

    def test_missing_git_admin_cannot_change_to_unfiltered_plain_capture(self):
        self.git('init', '-q')
        binding = bind_root(self.root)
        (self.root / '.git').rename(self.base / 'previous-admin')
        self.rejected(binding)

    def test_retargeted_gitfile_invalidates_enrollment_even_with_same_marker_inode(self):
        first, second = self.base / 'admin1', self.base / 'admin2'
        self.git('init', '-q', '--separate-git-dir', str(first))
        binding = bind_root(self.root)
        self.put(self.root / 'before.txt')
        self.assertIn('project/before.txt', self.members(binding))
        self.output.unlink()
        self.git('init', '-q', '--bare', str(second))
        (self.root / '.git').write_text('gitdir: ' + str(second) + '\n')
        self.rejected(binding)

    def test_private_parent_and_credential_names_override_index(self):
        self.git('init', '-q')
        for name in ('private/popular.txt', '.npmrc', '.pypirc', '.netrc', '.git-credentials', 'public.txt'):
            self.put(self.root / name)
        (self.root / 'private').chmod(0o700)
        self.git('add', '--force', '.')
        self.assertEqual(self.members(bind_root(self.root)), {'project/public.txt', 'selection.json'})

    def test_operator_global_and_repository_configured_excludes(self):
        self.git('init', '-q')
        self.put(self.root / 'keep.txt')
        self.put(self.root / 'hide.log')
        default_ignore = self.xdg / 'git' / 'ignore'
        default_ignore.parent.mkdir(parents=True)
        default_ignore.write_text('*.log\n')
        self.assertEqual(self.members(bind_root(self.root)), {'project/keep.txt', 'selection.json'})
        custom_ignore = self.base / 'local-rules'
        custom_ignore.write_text('*.txt\n')
        self.git('config', '--local', 'core.excludesFile', str(custom_ignore))
        binding = bind_root(self.root)
        self.assertEqual(self.members(binding), {'project/hide.log', 'selection.json'})
        self.output.unlink()
        custom_ignore.unlink()
        self.rejected(binding)
