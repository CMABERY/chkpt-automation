import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import uuid

from archive import restore, seal


def sha(data):
    return hashlib.sha256(data).hexdigest()


def tar_bytes(entries):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as tar:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.mode, info.size = 0o644, len(data)
            tar.addfile(info, io.BytesIO(data))
    return output.getvalue()


class ArchivePathTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.source = self.base / "source"
        self.source.mkdir()
        self.sid, self.token, self.event = str(uuid.uuid4()), uuid.uuid4().hex, "11223344"
        self.archive = self.source / "checkpoint.tar"
        self.journal = self.source / "session.jsonl"
        self.dest = self.base / "recovered"
        self.store = self.base / "state"
        self.scope = {"project_root": None, "skipped_large_files": [], "artifacts": []}
        self.fixture()

    def fixture(self, *, scope=None, entries=(), extra_envelope=()):
        selection = self.scope if scope is None else scope
        plane = tar_bytes([*entries, ("selection.json", json.dumps(selection).encode())])
        pending = self.store / "pending" / self.sid / self.token
        pending.mkdir(mode=0o700, parents=True, exist_ok=True)
        (pending / "files.tar").write_bytes(plane)
        data = {"capture_id": self.token, "files_sha256": sha(plane), "label": "sample"}
        rows = [{"type": "session", "id": self.sid, "version": 3},
                {"type": "custom", "id": self.event, "parentId": None, "customType": "chkpt.files.v1", "data": data}]
        prefix = b"".join(json.dumps(row).encode() + b"\n" for row in rows)
        self.journal.write_bytes(prefix)
        manifest = {"session_id": self.sid, "event_id": self.event, "parent_id": None, "capture_id": self.token,
                    "files_sha256": sha(plane), "journal_sha256": sha(prefix)}
        raw = tar_bytes([("manifest.json", json.dumps(manifest).encode()), ("session.jsonl", prefix),
                         ("files.tar", plane), *extra_envelope])
        self.archive.write_bytes(raw)
        self.pin = sha(raw)

    def test_input_aliases_do_not_authorize_reading_the_referent(self):
        alias = self.base / "alias"
        alias.symlink_to(self.source, target_is_directory=True)
        with self.assertRaises((OSError, ValueError)):
            seal(self.store, self.sid, self.token, alias / self.journal.name, self.event)
        self.assertFalse((self.store / "checkpoints" / self.sid / self.event).exists())
        with self.assertRaises((OSError, ValueError)):
            restore(alias / self.archive.name, self.pin, self.dest)
        self.assertFalse(self.dest.exists())

    def test_substituted_input_parent_during_read_is_rejected(self):
        original = self.archive.stat()
        moved = self.base / "relocated"
        fstat = os.fstat

        def change_parent(fd):
            st = fstat(fd)
            if os.path.samestat(st, original) and not moved.exists():
                self.source.rename(moved)
                self.source.symlink_to(moved, target_is_directory=True)
            return st

        with patch.object(os, "fstat", side_effect=change_parent), self.assertRaises((OSError, ValueError)):
            restore(self.archive, self.pin, self.dest)
        self.assertTrue(self.source.is_symlink())
        self.assertFalse(self.dest.exists())

    def test_staging_requires_protection_from_other_writers(self):
        shared = self.base / "shared"
        shared.mkdir()
        shared.chmod(0o777)
        with self.assertRaises((OSError, ValueError)):
            restore(self.archive, self.pin, shared / "new")
        self.assertEqual(list(shared.iterdir()), [])
        shared.chmod(0o1777)
        restore(self.archive, self.pin, shared / "new")
        self.assertEqual((shared / "new" / "session.jsonl").read_bytes(), self.journal.read_bytes())

    def test_protected_destination_is_never_replaced(self):
        self.dest.mkdir()
        sentinel = self.dest / "keep"
        sentinel.write_bytes(b"existing file")
        with self.assertRaises(FileExistsError):
            restore(self.archive, self.pin, self.dest)
        self.assertEqual(sentinel.read_bytes(), b"existing file")
        self.assertEqual(list(self.dest.iterdir()), [sentinel])

    def test_tampered_archive_is_not_published_on_retry_or_restored(self):
        result = seal(self.store, self.sid, self.token, self.journal, self.event)
        published = Path(result["archive"])
        with published.open("ab") as src:
            src.write(b"additional bytes")
        with self.assertRaises(ValueError):
            seal(self.store, self.sid, self.token, self.journal, self.event)
        with self.assertRaises(ValueError):
            restore(published, result["sha256"], self.dest)
        self.assertFalse(self.dest.exists())

    def test_matching_outer_digest_does_not_authorize_ambiguous_members(self):
        for options in ({"extra_envelope": [("manifest.json", b"{}") ]},
                        {"entries": [("selection.json", json.dumps(self.scope).encode())]}):
            with self.subTest(options=options):
                self.fixture(**options)
                with self.assertRaises(ValueError):
                    restore(self.archive, self.pin, self.dest)
                self.assertFalse(self.dest.exists())

    def test_member_bytes_and_names_must_match_declared_scope(self):
        payload = b"selected bytes"
        pin = {"name": "note", "path": "/example/note", "sha256": sha(payload)}
        pinned = {**self.scope, "artifacts": [pin]}
        for scope, entries in [(self.scope, [("project/note", payload)]),
                               (self.scope, [("artifacts/note", payload)]),
                               (pinned, []), (pinned, [("artifacts/note", b"different bytes")])]:
            with self.subTest(scope=scope, entries=entries):
                self.fixture(scope=scope, entries=entries)
                with self.assertRaises(ValueError):
                    restore(self.archive, self.pin, self.dest)
                self.assertFalse(self.dest.exists())
        self.fixture(scope=pinned, entries=[("artifacts/note", payload)])
        restore(self.archive, self.pin, self.dest)
        self.assertEqual((self.dest / "artifacts" / "note").read_bytes(), payload)
