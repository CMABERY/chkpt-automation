"""Select live worktree bytes (or explicitly pinned artifacts) for a file checkpoint."""

import errno
import hashlib
import io
import json
import os
import re
import select
import stat
import subprocess
import tarfile
import tempfile
from collections import deque
from contextlib import ExitStack, contextmanager, nullcontext
from pathlib import Path


_LIMIT = 10 * 1024 * 1024
_BLOCK = 128 * 1024
_EXCLUDED = {'.git', 'node_modules', '.venv', 'venv', '__pycache__', 'dist',
             'build', 'target', '.next', '.cache', '.npmrc', '.netrc', '.pypirc', '.git-credentials'}
_HANDLE = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
_DIRECTORY = _HANDLE | os.O_DIRECTORY
_NOT_A_DIRECTORY = {errno.ENOENT, errno.ENOTDIR, errno.ELOOP}


def _blocked(name):
    lower = name.lower()
    return (lower in _EXCLUDED or lower.startswith('.env') or
            lower.endswith(('.pem', '.key')) or 'secret' in lower or 'credential' in lower)


def _portable(name):
    # Do not emit a second path syntax or platform-specific undecodable bytes.
    return (name not in ('', '.', '..') and '/' not in name and '\\' not in name and
            all(c >= ' ' and c != '\x7f' and not '\ud800' <= c <= '\udfff' for c in name))


def _stamp(st):
    return st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _marker(fd):
    try:
        return os.stat('.git', dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _bare_repository(fd):
    # A bare Git directory has no worktree/.git marker.
    try:
        return (stat.S_ISREG(os.stat('HEAD', dir_fd=fd, follow_symlinks=False).st_mode) and
                all(stat.S_ISDIR(os.stat(d, dir_fd=fd, follow_symlinks=False).st_mode)
                    for d in ('refs', 'objects')))
    except FileNotFoundError:
        return False


def _excluded_directory(fd):
    return (os.fstat(fd).st_mode & 0o555 != 0o555 or
            _marker(fd) is not None or _bare_repository(fd))


@contextmanager
def _directories(start, names, *, project=False, allow_missing=False):
    """Pin every parent without following links; detect rename/replacement on return."""
    opened = []
    try:
        parent = start
        for name in names:
            try:
                child = os.open(name, _DIRECTORY, dir_fd=parent)
            except OSError as error:
                if allow_missing and error.errno in _NOT_A_DIRECTORY:
                    if error.errno != errno.ENOENT:
                        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
                        if stat.S_ISLNK(named.st_mode):
                            raise RuntimeError('link ancestor changed during capture') from error
                    yield None
                    return
                if not project or error.errno not in _NOT_A_DIRECTORY:
                    raise
                # Tracked names can legitimately be absent, or replaced by a symlink.
                yield None
                return
            opened.append((parent, name, child))
            if project and _excluded_directory(child):
                yield None
                return
            parent = child
        yield parent
        for ancestor, name, child in reversed(opened):
            if not os.path.samestat(os.fstat(child), os.stat(name, dir_fd=ancestor,
                                                            follow_symlinks=False)):
                raise RuntimeError('directory changed while capturing')
            if project and _excluded_directory(child):
                raise RuntimeError('directory eligibility changed while capturing')
    finally:
        for _, _, fd in reversed(opened):
            os.close(fd)


@contextmanager
def _absolute_directory(path):
    if path.anchor != '/' or '..' in path.parts:
        raise ValueError('locator must be absolute and canonical')
    anchor = os.open('/', _DIRECTORY)
    try:
        with _directories(anchor, path.parts[1:]) as fd:
            yield fd
    finally:
        os.close(anchor)


def _identity(fd):
    st = os.fstat(fd)
    return [st.st_dev, st.st_ino]


def _pointer(fd):
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > 8192:
        raise ValueError('unsafe Git administrative pointer')
    with open(f'/proc/self/fd/{fd}', 'rb') as source:
        value = source.read(8193)
    if len(value) != st.st_size or _stamp(st) != _stamp(os.fstat(fd)):
        raise RuntimeError('Git administrative pointer changed')
    return os.fsdecode(value.rstrip(b'\r\n'))


@contextmanager
def _handle(parent, name):
    fd = os.open(name, _HANDLE, dir_fd=parent)
    try:
        yield fd
        if not os.path.samestat(os.fstat(fd), os.stat(name, dir_fd=parent, follow_symlinks=False)):
            raise RuntimeError('Git administrative entry changed')
    finally:
        os.close(fd)


@contextmanager
def _selector(root, root_fd):
    # Discover only on ancestors of the binding. Keep the *actual* admin and
    # common directory descriptors for Git, including for linked worktrees.
    for tree in (root, *root.parents):
        with ExitStack() as stack:
            tree_fd = root_fd if tree == root else stack.enter_context(_absolute_directory(tree))
            if _bare_repository(tree_fd):
                raise ValueError('cannot bind inside a bare repository')
            if _marker(tree_fd) is None:
                continue
            marker = stack.enter_context(_handle(tree_fd, '.git'))
            admin_path = tree / '.git'
            if stat.S_ISDIR(os.fstat(marker).st_mode):
                admin = marker
            else:
                pointer = _pointer(marker)
                if not pointer.startswith('gitdir: ') or not pointer[8:]:
                    raise ValueError('invalid .git pointer')
                admin_path = (tree / pointer[8:]).resolve(strict=True)
                admin = stack.enter_context(_absolute_directory(admin_path))
            common = admin
            try:
                common_marker = stack.enter_context(_handle(admin, 'commondir'))
            except FileNotFoundError:
                pass
            else:
                where = _pointer(common_marker)
                if not where:
                    raise ValueError('invalid Git common directory pointer')
                common = stack.enter_context(_absolute_directory((admin_path / where).resolve(strict=True)))
            scope = root.relative_to(tree).as_posix()
            selector = {'kind': 'git', 'scope': scope, 'worktree': _identity(tree_fd),
                        'marker': _identity(marker), 'admin': _identity(admin), 'common': _identity(common)}
            yield (tree_fd, admin, common, scope), selector
            return
    yield (root_fd, None, None, '.'), {'kind': 'plain'}


@contextmanager
def _project(root, binding, *, recheck=True):
    if any(_blocked(part) for part in root.parts):
        raise ValueError('cannot bind inside an excluded directory')
    with _absolute_directory(root) as fd, _selector(root, fd) as (options, selector):
        current = {'root_identity': _identity(fd), 'selector': selector}
        if binding is not None and binding != current:
            raise ValueError('bound root or Git selector was replaced; enroll explicitly')
        yield fd, options, current
        if recheck:
            with _selector(root, fd) as (_, after):
                if after != selector:
                    raise RuntimeError('Git selector changed during capture')


def bind_root(root: Path) -> dict:
    """Identify the canonical root and selector that future captures must use."""
    with _project(root, None, recheck=False) as (_, _, binding):
        return binding


def _run_git(command, **options):
    # A malformed policy/config file can itself be a FIFO. Do not wait forever
    # for a rule source whose contents cannot safely be determined.
    try:
        return subprocess.run(command, stdin=subprocess.DEVNULL, timeout=30, **options)
    except subprocess.TimeoutExpired as error:
        raise RuntimeError('Git policy lookup timed out') from error


@contextmanager
def _exclude_file(cmd, cwd, env, fds):
    result = _run_git([*cmd, 'config', '--null', '--path', '--get', 'core.excludesFile'],
                            cwd=cwd, env=env, pass_fds=fds, capture_output=True)
    if result.returncode == 0 and not result.stderr and result.stdout.endswith(b'\0'):
        path = os.fsdecode(result.stdout[:-1])
        if not path:
            raise ValueError('empty configured Git excludesFile')
        path = Path(cwd) / path
    elif result.returncode == 1 and not result.stderr:
        path = Path(env.get('XDG_CONFIG_HOME') or Path(env['HOME']) / '.config') / 'git/ignore'
    else:
        raise RuntimeError('cannot determine Git excludesFile')
    try:
        pin = os.open(path, os.O_PATH | os.O_CLOEXEC)
    except FileNotFoundError:
        if result.returncode == 0 or path.is_symlink():
            raise
        yield None  # An absent *default* global ignore file is normal.
        if path.exists() or path.is_symlink():
            raise RuntimeError('global Git ignore file appeared during capture')
        return
    try:
        st = os.fstat(pin)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError('Git excludesFile is not a regular file')
        with open(f'/proc/self/fd/{pin}', 'rb') as source:
            yield source.fileno()
        if _stamp(st) != _stamp(os.stat(path)):
            raise RuntimeError('Git excludesFile changed during capture')
    finally:
        os.close(pin)


def _git_names(options):
    tree_fd, admin, common, scope = options
    # Keep only standard user config locations, not environment redirects or helpers.
    env = {'PATH': os.defpath, 'HOME': os.environ.get('HOME') or str(Path.home()), 'LC_ALL': 'C',
           'GIT_CONFIG_NOSYSTEM': '1', 'GIT_OPTIONAL_LOCKS': '0', 'GIT_NO_LAZY_FETCH': '1',
           'GIT_ALLOW_PROTOCOL': '', 'GIT_TERMINAL_PROMPT': '0'}
    if xdg := os.environ.get('XDG_CONFIG_HOME'):
        if not Path(xdg).is_absolute():
            raise ValueError('XDG_CONFIG_HOME must be absolute')
        env['XDG_CONFIG_HOME'] = xdg
    if not Path(env['HOME']).is_absolute():
        raise ValueError('HOME must be absolute')
    with ExitStack() as stack:
        fds = (tree_fd,)
        if admin is None:
            gitdir = stack.enter_context(tempfile.TemporaryDirectory(dir='/tmp'))
            init = _run_git(['git', 'init', '--quiet', '--bare', '--template=', gitdir], cwd='/',
                                  env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if init.returncode:
                raise RuntimeError('could not initialize private Git selector')
        else:
            gitdir = f'/proc/self/fd/{admin}'
            env['GIT_COMMON_DIR'] = f'/proc/self/fd/{common}'
            fds = tuple({tree_fd, admin, common})
        cwd = f'/proc/self/fd/{tree_fd}'
        prefix = '' if scope == '.' else scope + '/'
        cmd = ['git', '--literal-pathspecs', '--git-dir=' + gitdir, '--work-tree=.', '-c', 'core.fsmonitor=false',
               '-c', 'core.untrackedCache=false', '-c', 'core.hooksPath=/dev/null', '-c', 'submodule.recurse=false']
        exclude = stack.enter_context(_exclude_file(cmd, cwd, env, fds))
        if exclude is not None:
            fds += (exclude,)
            cmd.extend(('-c', f'core.excludesFile=/proc/self/fd/{exclude}'))
        cmd.extend(('ls-files', '--cached', '--others', '--deduplicate', '-z', '--exclude-standard'))
        # Keep Git from walking heavyweight untracked subtrees. Apply all exclusions
        # again to its output: --exclude does not filter the tracked index entries.
        cmd.extend('--exclude=' + pattern for pattern in sorted(_EXCLUDED))
        cmd.extend('--exclude=' + pattern for pattern in
                   ('.env*', '*.pem', '*.key', '*secret*', '*credential*'))
        cmd.extend(('--', scope))
        errors = stack.enter_context(tempfile.TemporaryFile())
        with subprocess.Popen(cmd, cwd=cwd, pass_fds=fds, env=env,
                              stdout=subprocess.PIPE, stderr=errors) as proc:
            try:
                remainder = b''
                poll = select.poll()
                poll.register(proc.stdout, select.POLLIN)
                while True:
                    if not poll.poll(30_000):
                        raise RuntimeError('Git file selection stalled')
                    block = os.read(proc.stdout.fileno(), _BLOCK)
                    if not block:
                        break
                    fields = (remainder + block).split(b'\0')
                    remainder = fields.pop()
                    for field in fields:
                        path = os.fsdecode(field)
                        if path.startswith(prefix):
                            yield path[len(prefix):]
                if remainder or proc.wait() or errors.tell():
                    raise RuntimeError('Git project selection failed')
            finally:
                proc.stdout.close()
                if proc.poll() is None:
                    proc.kill()


class _HashingReader:
    def __init__(self, source):
        self.source = source
        self.digest = hashlib.sha256()

    def read(self, n):
        block = self.source.read(n)
        self.digest.update(block)
        return block


def _project_mode(st):
    mode = (0o555 if st.st_mode & 0o111 else 0o444) | (st.st_mode & 0o200)
    return mode if st.st_mode & mode == mode else None


def _write_regular(tar, member, fd, before, mode, expected=None):
    info = tarfile.TarInfo(member)
    info.size, info.mode = before.st_size, mode
    # The O_PATH handle pins a known regular inode before opening it for data;
    # even a racing replacement with a FIFO or device is never opened for I/O.
    with open(f'/proc/self/fd/{fd}', 'rb', buffering=0) as source:
        if _stamp(os.fstat(source.fileno())) != _stamp(before):
            raise RuntimeError('file changed before capture')
        reader = _HashingReader(source) if expected is not None else source
        tar.addfile(info, reader)
        if expected is not None and reader.digest.hexdigest() != expected:
            raise ValueError('pinned artifact digest mismatch')


_DENIED = object()


def _live_target(root_fd, parts, item):
    # Check even ignored and unselected links. Never open the endpoint for data
    # or let the kernel follow a link (including from an intermediate directory).
    with _directories(root_fd, parts, allow_missing=True) as parent:
        if parent is None:
            return None
        try:
            entry = os.open(item, _HANDLE, dir_fd=parent)
        except FileNotFoundError:
            return None
        try:
            st = os.fstat(entry)
            target = None
            if stat.S_ISLNK(st.st_mode):
                target = os.readlink('', dir_fd=entry)
            elif stat.S_ISDIR(st.st_mode) and _excluded_directory(entry):
                target = _DENIED
            if not os.path.samestat(st, os.stat(item, dir_fd=parent, follow_symlinks=False)):
                raise RuntimeError('link endpoint changed during capture')
            return target
        finally:
            os.close(entry)


def _safe_link(path, target, lookup):
    """Expand links before '..'; a nonexistent confined endpoint is fine."""
    if target.startswith('/'):
        return False
    parts = path.split('/')[:-1]
    todo = deque(target.split('/'))
    followed = 1
    while todo:
        item = todo.popleft()
        if item in ('', '.'):
            continue
        if item == '..':
            if not parts:
                return False
            parts.pop()
            continue
        if not _portable(item) or _blocked(item):
            return False
        next_link = lookup(parts, item)
        if next_link is None:
            parts.append(item)
            continue
        followed += 1
        if next_link is _DENIED or next_link.startswith('/') or followed > 40:
            return False
        todo.extendleft(reversed(next_link.split('/')))
    return True


def _write_links(tar, root_fd, links, skipped):
    def live(parts, item):
        return _live_target(root_fd, parts, item)

    def archived(parts, item):
        return links.get('/'.join((*parts, item)))

    # Omitting a link can change how later '..' steps resolve. Re-evaluate the
    # archive namespace after removals, not just the original worktree graph.
    for lookup in (live, archived):
        while links:
            unsafe = [path for path, target in links.items() if not _safe_link(path, target, lookup)]
            if not unsafe:
                break
            skipped.extend(unsafe)
            for path in unsafe:
                del links[path]
            if lookup is live:
                break
    for path, target in links.items():
        info = tarfile.TarInfo('project/' + path)
        info.type, info.linkname, info.mode = tarfile.SYMTYPE, target, 0o777
        tar.addfile(info)


def _capture_project(tar, project, selection):
    files, dirs, links = set(), {''}, {}
    root_fd, options, _ = project
    names = _git_names(options)
    try:
        for rel in names:
            parts = rel.split('/')
            if any(not _portable(p) or _blocked(p) for p in parts):
                continue
            with _directories(root_fd, parts[:-1], project=True) as parent:
                if parent is None:
                    continue
                try:
                    fd = os.open(parts[-1], _HANDLE, dir_fd=parent)
                except FileNotFoundError:
                    continue  # Tracked deletion.
                try:
                    st = os.fstat(fd)
                    if (stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode)) and (
                            rel in files or rel in links or rel in dirs):
                        raise RuntimeError('duplicate or conflicting project entry')
                    if stat.S_ISLNK(st.st_mode):
                        links[rel] = os.readlink('', dir_fd=fd)
                    elif stat.S_ISREG(st.st_mode):
                        mode = _project_mode(st)
                        if mode is None:
                            continue
                        if st.st_size > _LIMIT:
                            selection['skipped_large_files'].append({'path': rel, 'bytes': st.st_size})
                            continue
                        _write_regular(tar, 'project/' + rel, fd, st, mode)
                        files.add(rel)
                    else:
                        continue
                    if _stamp(os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)) != _stamp(st):
                        raise RuntimeError('project file changed while capturing')
                    for end in range(1, len(parts)):
                        ancestor = '/'.join(parts[:end])
                        if ancestor in files or ancestor in links:
                            raise RuntimeError('project file replaced by directory during capture')
                        dirs.add(ancestor)
                finally:
                    os.close(fd)
    finally:
        names.close()
    _write_links(tar, root_fd, links, selection['skipped_unsafe_links'])


def _capture_artifacts(tar, artifacts):
    seen = set()
    pins = []
    for artifact in artifacts:
        name, path, digest = artifact['name'], Path(artifact['path']), artifact['sha256']
        if (not _portable(name) or _blocked(name) or name in seen or path.anchor != '/' or
                any(not _portable(p) or _blocked(p) for p in path.parts[1:]) or
                not re.fullmatch('[0-9a-f]{64}', digest)):
            raise ValueError('invalid pinned artifact locator, name or digest')
        seen.add(name)
        with _absolute_directory(path.parent) as parent:
            fd = os.open(path.name, _HANDLE, dir_fd=parent)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_size > _LIMIT:
                    raise ValueError('pinned artifact is not an eligible regular file')
                # Private pins never become world-readable or executable in recovery.
                mode = _project_mode(st) or 0o600
                if st.st_mode & mode != mode:
                    raise ValueError('cannot retain pinned artifact without widening permissions')
                _write_regular(tar, 'artifacts/' + name, fd, st, mode, digest)
                if _stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False)) != _stamp(st):
                    raise RuntimeError('pinned artifact changed while capturing')
            finally:
                os.close(fd)
        pins.append({'name': name, 'path': os.fspath(artifact['path']), 'sha256': digest})
    return pins


def capture_plane(root: Path | None, artifacts: list[dict], output: Path, *, binding=None) -> None:
    """Publish a complete private tar, or leave the requested output untouched."""
    selection = {'project_root': str(root) if root is not None else None,
                 'skipped_large_files': [], 'skipped_unsafe_links': []}
    if root is None and binding is not None:
        raise ValueError('a rootless capture cannot have a project binding')
    with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as pending:
        try:
            context = nullcontext() if root is None else _project(root, binding)
            with context as project, tarfile.open(fileobj=pending, mode='w', copybufsize=_BLOCK) as tar:
                if project is not None:
                    _capture_project(tar, project, selection)
                selection['artifacts'] = _capture_artifacts(tar, artifacts)
                data = json.dumps(selection, separators=(',', ':')).encode()
                info = tarfile.TarInfo('selection.json')
                info.size, info.mode = len(data), 0o600
                tar.addfile(info, io.BytesIO(data))
            pending.flush()
            os.fsync(pending.fileno())
            os.replace(pending.name, output)
        finally:
            Path(pending.name).unlink(missing_ok=True)
