"""Seal and recover a byte-bound native OMP journal prefix (Linux, uncompressed tar)."""

from contextlib import contextmanager
import ctypes
import errno
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import tempfile
import time


_CHUNK = 256 * 1024
_FILE_LIMIT = 10 * 1024 * 1024
_METADATA_LIMIT = 16 * 1024 * 1024
_LINE_LIMIT = 128 * 1024 * 1024
_MEMBER_LIMIT = 1_000_000
_DIR = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
_ENVELOPE = {"manifest.json", "session.jsonl", "files.tar"}
_FIELDS = ("session_id", "event_id", "parent_id", "journal_sha256", "files_sha256", "capture_id")


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _identifier(s):
    _require(isinstance(s, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", s), "invalid checkpoint identifier")
    return s


def _digest(s):
    _require(isinstance(s, str) and re.fullmatch(r"[0-9a-f]{64}", s), "invalid SHA-256 digest")
    return s


def _json(raw):
    def unique(pairs):
        obj = dict(pairs)
        _require(len(pairs) == len(obj), "ambiguous JSON object")
        return obj

    def invalid(_):
        raise ValueError("non-JSON number")

    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)
    except (ValueError, RecursionError):
        raise ValueError("malformed checkpoint JSON") from None
    _require(isinstance(obj, dict), "expected JSON object")
    return obj


@contextmanager
def _dir(path, create=False):
    """Pin every component. A symlink leading to an otherwise safe basename isn't safe."""
    path = Path(path)
    fd = os.open("/" if path.is_absolute() else ".", _DIR)
    try:
        for part in path.parts[int(path.is_absolute()):]:
            _require(part != "..", "parent traversal in directory path")
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                else:
                    os.fsync(fd)
            child = os.open(part, _DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _input_parent(path):
    path = Path(path).absolute()
    with _dir(path.parent) as fd:
        yield fd, path.name
        # A parent swapped during the read is no longer the requested locator,
        # even if its replacement symlink happens to point to the same inode.
        with _dir(path.parent) as current:
            _require(os.path.samestat(os.fstat(current), os.fstat(fd)), "input parent directory changed")


def _regular(path, *, dir_fd=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError("expected regular file")
    return os.fdopen(fd, "rb")


@contextmanager
def _create(path):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as dst:
        yield dst
        dst.flush()
        os.fsync(dst.fileno())


def _sync_dir(path):
    fd = os.open(path, _DIR)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _noreplace(src, parent_fd, name):
    # POSIX rename replaces even an existing empty directory. Linux NOREPLACE
    # makes publishing the entire validated tree a single non-clobber operation.
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        fn = libc.renameat2
    except AttributeError:
        raise RuntimeError("atomic no-replace rename is unavailable") from None
    fn.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    fn.restype = ctypes.c_int
    if fn(-100, os.fsencode(src), parent_fd, os.fsencode(name), 1) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    os.fsync(parent_fd)


def _transfer(src, size, dst=None, hasher=None):
    while size:
        buf = src.read(min(_CHUNK, size))
        _require(bool(buf), "truncated checkpoint data")
        if dst is not None:
            dst.write(buf)
        if hasher is not None:
            hasher.update(buf)
        size -= len(buf)


def _sha(src, size, dst=None):
    h = hashlib.sha256()
    _transfer(src, size, dst, h)
    return h.hexdigest()


class _NotPersisted(Exception):
    pass


def _prefix(src, size, sid, token, event, dst=None):
    """Validate the native tree (not just its active branch) up to the named entry."""
    h = hashlib.sha256()
    seen = set()
    title = header = False
    remaining = size
    while remaining:
        line = src.readline(min(_LINE_LIMIT + 1, remaining))
        _require(len(line) <= _LINE_LIMIT, "journal record exceeds validation limit")
        if not line.endswith(b"\n"):
            raise _NotPersisted
        remaining -= len(line)
        obj = _json(line)
        h.update(line)
        if dst is not None:
            dst.write(line)
        kind = obj.get("type")
        if not header:
            if kind == "title" and not title:
                title = True
                continue
            _require(kind == "session" and obj.get("id") == sid and obj.get("version") == 3,
                     "expected native v3 session header for enrolled session")
            header = True
            continue
        _require(isinstance(kind, str) and kind and kind not in ("session", "title"), "invalid session entry type")
        entry = _identifier(obj.get("id"))
        parent = obj.get("parentId")
        _require(entry not in seen and "parentId" in obj and
                 (parent is None or isinstance(parent, str) and parent in seen), "invalid journal entry lineage")
        seen.add(entry)
        if entry == event:
            data = obj.get("data")
            _require(kind == "custom" and obj.get("customType") == "chkpt.files.v1" and isinstance(data, dict)
                     and data.get("capture_id") == token and isinstance(data.get("label"), str),
                     "journal entry does not bind this file checkpoint")
            return {"session_id": sid, "event_id": event, "parent_id": parent,
                    "capture_id": token, "files_sha256": _digest(data.get("files_sha256")),
                    "journal_sha256": h.hexdigest()}, remaining
    raise _NotPersisted


def _stamp(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _live_prefix(path, sid, token, event, dst):
    with _input_parent(path) as (parent, name):
        return _wait_prefix(parent, name, sid, token, event, dst)


def _wait_prefix(parent, name, sid, token, event, dst):
    # OMP can append asynchronously or atomically replace the journal. Do not
    # read its body over and over while waiting for a change in the disk state.
    deadline = time.monotonic() + 5
    last = None
    while True:
        try:
            with _regular(name, dir_fd=parent) as src:
                before = os.fstat(src.fileno())
                stamp = _stamp(before)
                if stamp != last:
                    last = stamp
                    dst.seek(0)
                    dst.truncate()
                    try:
                        result, _ = _prefix(src, before.st_size, sid, token, event, dst)
                    except _NotPersisted:
                        pass
                    except ValueError:
                        if _stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) == stamp:
                            raise
                    else:
                        os.fsync(src.fileno())
                        if _stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) == stamp:
                            return result
        except FileNotFoundError:
            last = None
        delay = deadline - time.monotonic()
        if delay <= 0:
            raise RuntimeError("complete checkpoint event not persisted in a stable journal before timeout")
        time.sleep(min(delay, 0.08))


def _pax(raw):
    # Only the local PAX fields emitted by the portable producer. In particular,
    # never interpret sparse extents, global headers or a second embedded tar.
    fields = {}
    pos = 0
    while pos < len(raw):
        space = raw.find(b" ", pos, pos + 10)
        _require(space > pos and raw[pos:space].isdigit(), "invalid PAX length")
        end = pos + int(raw[pos:space])
        _require(space + 1 < end <= len(raw) and raw[end-1:end] == b"\n", "invalid PAX record")
        key, sep, val = raw[space+1:end-1].partition(b"=")
        _require(sep and key not in fields and key in {b"path", b"linkpath", b"size", b"mtime", b"atime", b"ctime",
                                                       b"uid", b"gid", b"uname", b"gname", b"hdrcharset"},
                 "unsupported or ambiguous PAX field")
        fields[key] = val
        pos = end
    return fields


def _members(src, start, size, limit):
    """Read the narrow uncompressed interchange format; never auto-extract.

    Bound extensions before allocation and check the full trailer: a generic
    permissive tar reader may silently stop at a bad header or hide later data.
    """
    end = start + size
    _require(size % 512 == 0, "misaligned tar size")
    pos, count, pax = start, 0, None
    while pos + 512 <= end:
        src.seek(pos)
        block = src.read(512)
        _require(len(block) == 512, "truncated tar header")
        pos += 512
        if block == bytes(512):
            _require(pax is None and end - pos >= 512, "incomplete tar trailer")
            while pos < end:
                pad = src.read(min(_CHUNK, end-pos))
                _require(pad and pad.count(0) == len(pad), "non-padding bytes after tar end")
                pos += len(pad)
            return
        try:
            m = tarfile.TarInfo.frombuf(block, "utf-8", "surrogateescape")
        except (tarfile.TarError, ValueError, OverflowError):
            raise ValueError("invalid tar header") from None
        if m.type == tarfile.XHDTYPE:
            _require(pax is None and 0 < m.size <= 65536 and pos+m.size <= end, "invalid local PAX header")
            pax = _pax(src.read(m.size))
        else:
            _require(m.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.SYMTYPE), "forbidden tar member type")
            if pax is not None:
                if b"path" in pax:
                    m.name = os.fsdecode(pax[b"path"])
                if b"linkpath" in pax:
                    m.linkname = os.fsdecode(pax[b"linkpath"])
                if b"size" in pax:
                    v = pax[b"size"]
                    _require(v.isdigit() and len(v) <= 20, "invalid PAX size")
                    m.size = int(v)
                pax = None
            count += 1
            _require(count <= limit and 0 <= m.size <= end-pos, "tar member count or size out of bounds")
            yield m, pos
        pos += (m.size + 511) // 512 * 512
    raise ValueError("missing tar trailer")


def _parts(name):
    parts = name.split("/")
    _require("\0" not in name and len(os.fsencode(name)) < 4096 and
             all(p not in ("", ".", "..") and len(os.fsencode(p)) <= 255 for p in parts), "unsafe archive path")
    return parts


def _check_links(links):
    # Resolve in kernel order: expanding a link BEFORE processing the next '..'
    # matters. Never use host files to decide where an archived link points.
    for name, target in links.items():
        stack = name.split("/")[:-1]
        todo = list(reversed(target.split("/")))
        hops = 1
        while todo:
            p = todo.pop()
            if p in ("", "."):
                continue
            if p == "..":
                _require(len(stack) > 1, "link leaves captured project")
                stack.pop()
                continue
            stack.append(p)
            link = links.get("/".join(stack))
            if link is not None:
                hops += 1
                _require(hops <= 40, "cyclic or excessive symlink chain")
                stack.pop()
                todo.extend(reversed(link.split("/")))


def _declared_scope(selection):
    def locator(s):
        _require(isinstance(s, str) and s.startswith("/"), "expected absolute scope locator")
        _parts(s[1:])  # Canonical syntax only; never consult the original host.

    _require("project_root" in selection and isinstance(selection.get("artifacts"), list),
             "missing declared selection scope")
    root = selection["project_root"]
    if root is not None:
        locator(root)
    declared = {}
    for pin in selection["artifacts"]:
        _require(isinstance(pin, dict) and isinstance(pin.get("name"), str) and
                 re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", pin["name"]) and pin["name"] not in declared,
                 "invalid or duplicate declared artifact name")
        locator(pin.get("path"))
        declared[pin["name"]] = _digest(pin.get("sha256"))
    return root, declared


def _plane(src, start, size, out):
    seen, dirs, links = set(), set(), {}
    skipped = None
    actual_pins = {}
    for m, offset in _members(src, start, size, _MEMBER_LIMIT):
        name = m.name
        parts = _parts(name)
        _require(name not in seen and name not in dirs, "duplicate or conflicting file path")
        seen.add(name)
        parent = name
        while "/" in parent:
            parent = parent.rpartition("/")[0]
            _require(parent not in seen, "archive file has children")
            if parent in dirs:
                break
            dirs.add(parent)
        project = len(parts) >= 2 and parts[0] == "project"
        artifact = (len(parts) == 2 and parts[0] == "artifacts" and
                    re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", parts[1]))
        _require(name == "selection.json" or project or artifact, "unexpected files.tar path")
        if m.issym():
            _require(project and m.size == 0 and m.linkname and not m.linkname.startswith("/") and
                     "\0" not in m.linkname and len(os.fsencode(m.linkname)) < 4096, "unsafe tar symlink")
            links[name] = m.linkname
            continue
        _require(not m.linkname, "link target on regular file")
        if name == "selection.json":
            _require(m.size <= _METADATA_LIMIT, "selection metadata exceeds limit")
            src.seek(offset)
            raw = src.read(m.size)
            selection = _json(raw)
            root, declared = _declared_scope(selection)
            report = selection.get("skipped_large_files")
            _require(isinstance(report, list), "missing skipped_large_files report")
            skipped = []
            for item in report:
                _require(isinstance(item, dict) and isinstance(item.get("path"), str) and
                         type(item.get("bytes")) is int and item["bytes"] > _FILE_LIMIT, "invalid skipped-file report")
                _parts(item["path"])
                skipped.append({"path": item["path"], "bytes": item["bytes"]})
            if out is not None:
                with _create(out / name) as dst:
                    dst.write(raw)
        else:
            _require(m.size <= _FILE_LIMIT, "file exceeds checkpoint size limit")
            if out is not None:
                path = out / name
                _parents(out, parts[:-1])
                src.seek(offset)
                with _create(path) as dst:
                    if artifact:
                        actual_pins[parts[1]] = _sha(src, m.size, dst)
                    else:
                        _transfer(src, m.size, dst)
                    os.fchmod(dst.fileno(), m.mode & (0o755 if project else 0o600))
            elif artifact:
                src.seek(offset)
                actual_pins[parts[1]] = _sha(src, m.size)
    _require(skipped is not None, "missing selection.json")
    _require(root is not None or ("project" not in dirs and not skipped), "undeclared project selection")
    _require(actual_pins == declared, "artifact members do not match declared pins")
    _check_links(links)
    if out is not None:
        for name, target in links.items():
            _parents(out, name.split("/")[:-1])
            os.symlink(target, out / name)
        for name in dirs:
            _sync_dir(out / name)
    return skipped


def _parents(root, parts):
    # Only internally created directories exist in our private stage. Links are
    # created last, after checking no archived path has a non-directory ancestor.
    for part in parts:
        root = root / part
        root.mkdir(mode=0o700, exist_ok=True)


def _inspect(src, size, out=None):
    env = {}
    for m, offset in _members(src, 0, size, len(_ENVELOPE)):
        _require(m.name in _ENVELOPE and m.name not in env and m.isreg() and not m.linkname,
                 "unexpected, linked, or duplicate envelope member")
        env[m.name] = (offset, m.size)
    _require(env.keys() == _ENVELOPE, "incomplete checkpoint envelope")
    pos, n = env["manifest.json"]
    _require(0 < n <= 65536, "invalid manifest size")
    src.seek(pos)
    raw = src.read(n)
    manifest = _json(raw)
    _require(all(k in manifest for k in _FIELDS), "incomplete checkpoint manifest")
    sid, event, token = (_identifier(manifest[k]) for k in ("session_id", "event_id", "capture_id"))
    pos, n = env["session.jsonl"]
    src.seek(pos)
    try:
        if out is None:
            actual, remaining = _prefix(src, n, sid, token, event)
        else:
            with _create(out / "session.jsonl") as dst:
                actual, remaining = _prefix(src, n, sid, token, event, dst)
    except _NotPersisted:
        raise ValueError("bound checkpoint entry missing from journal prefix") from None
    _require(not remaining and all(actual[k] == manifest[k] for k in _FIELDS), "manifest and journal prefix disagree")
    pos, n = env["files.tar"]
    src.seek(pos)
    _require(_sha(src, n) == actual["files_sha256"], "files.tar digest does not match checkpoint entry")
    skipped = _plane(src, pos, n, out)
    if out is not None:
        with _create(out / "manifest.json") as dst:
            dst.write(raw)
    return actual, skipped


def _add(tar, name, fp, size):
    member = tarfile.TarInfo(name)
    member.size = size
    member.mode = 0o600
    tar.addfile(member, fp)


def _discard_pending(store, sid, token, digest, captured=None):
    """Best-effort after commit only. Never recursively remove the pending dir."""
    try:
        with _dir(store / "pending" / sid) as parent:
            pd = os.open(token, _DIR, dir_fd=parent)
            try:
                with _regular(f"/proc/self/fd/{pd}/files.tar") as fp:
                    st = os.fstat(fp.fileno())
                    if captured is None:
                        # Recovery after a crash between publication and cleanup.
                        if _sha(fp, st.st_size) != digest:
                            return
                    elif _stamp(st) != captured:
                        return
                    named = os.stat("files.tar", dir_fd=pd, follow_symlinks=False)
                    if _stamp(named) != _stamp(st):
                        return
                    os.unlink("files.tar", dir_fd=pd)
                if os.path.samestat(os.fstat(pd), os.stat(token, dir_fd=parent, follow_symlinks=False)):
                    os.rmdir(token, dir_fd=parent)  # succeeds only when empty
            finally:
                os.close(pd)
    except (OSError, ValueError):
        # Leftover staging bytes are not part of the already committed receipt.
        pass


def _sealed_result(dir_fd, final, expected):
    # An existing checkpoint can satisfy a retry without pending file bytes, but
    # only if its separate receipt, actual envelope and requested binding agree.
    with _regular("checkpoint.tar.sha256", dir_fd=dir_fd) as receipt:
        pin = receipt.read(160)
        _require(re.fullmatch(rb"[0-9a-f]{64}  checkpoint\.tar\n", pin), "invalid external checkpoint receipt")
        digest = pin[:64].decode("ascii")
    with _regular("checkpoint.tar", dir_fd=dir_fd) as src:
        before = os.fstat(src.fileno())
        n = before.st_size
        _require(_sha(src, n) == digest and not src.read(1), "published archive does not match its receipt")
        actual, skipped = _inspect(src, n)
        _require(actual == expected, "checkpoint already exists with a different binding")
        named = os.stat("checkpoint.tar", dir_fd=dir_fd, follow_symlinks=False)
        _require(_stamp(before) == _stamp(os.fstat(src.fileno())) == _stamp(named),
                 "published archive changed during inspection")
    return {**actual, "archive": str(final / "checkpoint.tar"), "sha256": digest, "skipped_large_file_count": len(skipped)}


def seal(store: Path, sid: str, token: str, journal: Path, event: str) -> dict:
    """Publish a validated tar and its external SHA-256 receipt, together or not at all."""
    for part in (sid, token, event):
        _identifier(part)
    store = Path(store).absolute()
    base = store / "checkpoints" / sid
    final = base / event
    with _dir(base, create=True) as parent_fd:
        pinned = Path(f"/proc/self/fd/{parent_fd}")
        with tempfile.TemporaryDirectory(prefix=".seal-", dir=pinned) as tmp:
            tmp = Path(tmp)
            with tempfile.TemporaryFile(dir=tmp) as prefix:
                expected = _live_prefix(Path(journal), sid, token, event, prefix)
                # Serialize concurrent seal/cleanup of a prepared token in this session.
                fcntl.flock(parent_fd, fcntl.LOCK_EX)
                try:
                    existing_fd = os.open(event, _DIR, dir_fd=parent_fd)
                except FileNotFoundError:
                    pass
                else:
                    try:
                        result = _sealed_result(existing_fd, final, expected)
                        os.fsync(parent_fd)
                        _discard_pending(store, sid, token, expected["files_sha256"])
                        return result
                    finally:
                        os.close(existing_fd)
                publish = tmp / "publish"
                publish.mkdir(mode=0o700)
                bundle = publish / "checkpoint.tar"
                manifest = json.dumps(expected, sort_keys=True, separators=(",", ":")).encode() + b"\n"
                with _dir(store / "pending" / sid / token) as pd, _regular(f"/proc/self/fd/{pd}/files.tar") as files:
                    captured = _stamp(os.fstat(files.fileno()))
                    with _create(bundle) as fp:
                        with tarfile.open(fileobj=fp, mode="w:", format=tarfile.PAX_FORMAT) as tar:
                            _add(tar, "manifest.json", io.BytesIO(manifest), len(manifest))
                            size = prefix.tell()
                            prefix.seek(0)
                            _add(tar, "session.jsonl", prefix, size)
                            _add(tar, "files.tar", files, captured[2])
            with _regular(bundle) as src:
                size = os.fstat(src.fileno()).st_size
                digest = _sha(src, size)
                actual, skipped = _inspect(src, size)
                _require(actual == expected, "completed archive lost the requested binding")
            with _create(publish / "checkpoint.tar.sha256") as receipt:
                receipt.write(f"{digest}  checkpoint.tar\n".encode("ascii"))
            _sync_dir(publish)
            try:
                _noreplace(publish, parent_fd, event)
            except FileExistsError:
                fd = os.open(event, _DIR, dir_fd=parent_fd)
                try:
                    result = _sealed_result(fd, final, expected)
                    os.fsync(parent_fd)
                    _discard_pending(store, sid, token, expected["files_sha256"], captured)
                    return result
                finally:
                    os.close(fd)
            _discard_pending(store, sid, token, expected["files_sha256"], captured)
            return {**actual, "archive": str(final / "checkpoint.tar"), "sha256": digest,
                    "skipped_large_file_count": len(skipped)}


def restore(archive: Path, expected_sha: str, dest: Path) -> dict:
    """Authenticate bytes before parsing; extract only into a new sibling stage."""
    _digest(expected_sha)
    dest = Path(dest)
    _require(dest.name not in ("", ".", ".."), "destination must name a new directory")
    with _dir(dest.parent) as parent_fd:
        owner = os.fstat(parent_fd)
        _require(owner.st_uid in (os.geteuid(), 0) and
                 (not owner.st_mode & 0o022 or owner.st_mode & stat.S_ISVTX), "unsafe restore staging parent")
        try:
            os.stat(dest.name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError(errno.EEXIST, "restore destination already exists")
        pinned = Path(f"/proc/self/fd/{parent_fd}")
        with tempfile.TemporaryDirectory(prefix=".restore-", dir=pinned) as tmp:
            tmp = Path(tmp)
            # The caller controls the source, possibly even while we read it.
            # Verify a private spool, not a pathname we intend to reopen later.
            with tempfile.TemporaryFile(dir=tmp) as verified:
                with _input_parent(archive) as (parent, name), _regular(name, dir_fd=parent) as src:
                    n = os.fstat(src.fileno()).st_size
                    _require(_sha(src, n, verified) == expected_sha and not src.read(1), "checkpoint SHA-256 mismatch")
                out = tmp / "recovery"
                out.mkdir(mode=0o700)
                actual, skipped = _inspect(verified, n, out)
                _sync_dir(out)
            _noreplace(out, parent_fd, dest.name)
    return {**actual, "archive": str(Path(archive).absolute()), "sha256": expected_sha,
            "destination": str(dest.absolute()), "skipped_large_files": skipped}

