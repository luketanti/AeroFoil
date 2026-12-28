import os
import shutil
import struct
import subprocess
import unittest
import uuid
import zipfile
import zlib
from unittest.mock import patch

from app import addon_storage
from app import library_archives
from app.downloads import archives
from app.downloads import manager


REPO_TMP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".tmp")
UPDATE_NAME = "Example Title [0100000000001800][v65536].nsp"
NSP = (struct.pack("<4sIII", b"PFS0", 1, 6, 0) +
       struct.pack("<QQII", 0, 7, 0, 0) + b"x.nca\0" + b"example")
SEVEN_ZIP = addon_storage.seven_zip()


def rar_header(kind, flags, body=b""):
    raw = struct.pack("<BHH", kind, flags, len(body) + 7) + body
    return struct.pack("<H", zlib.crc32(raw) & 0xFFFF) + raw


def make_rar(name, data=NSP, attributes=0o100644):
    """A stored RAR4 archive with one Unix entry."""
    encoded = name.encode()
    info = struct.pack("<IIBIIBBHI", len(data), len(data), 3, zlib.crc32(data),
                       0, 20, 0x30, len(encoded), attributes) + encoded
    return (b"Rar!\x1a\x07\x00" + rar_header(0x73, 0, bytes(6)) +
            rar_header(0x74, 0x8000, info) + data + rar_header(0x7B, 0x4000))


def make_rar_volumes(name, data=NSP):
    """The same entry stored across two RAR4 volumes."""
    encoded = name.encode()
    volumes = []
    for index, chunk in enumerate((data[:20], data[20:])):
        info = struct.pack("<IIBIIBBHI", len(chunk), len(data), 2, zlib.crc32(data if index else chunk),
                           0, 20, 0x30, len(encoded), 32) + encoded
        volumes.append(b"Rar!\x1a\x07\x00" + rar_header(0x73, 0x11 if index else 0x111, bytes(6)) +
                       rar_header(0x74, 0x8001 if index else 0x8002, info) + chunk +
                       rar_header(0x7B, 0x4000 if index else 0x4001))
    return volumes


class ArchiveFixtureMixin:
    def setUp(self):
        self.root = os.path.join(REPO_TMP, f"archive-releases-{uuid.uuid4().hex}")
        self.downloads = os.path.join(self.root, "downloads")
        self.library = os.path.join(self.root, "library")
        os.makedirs(self.downloads)
        os.makedirs(self.library)
        self.addCleanup(shutil.rmtree, self.root, True)

    def make_zip_release(self, members=None):
        release = os.path.join(self.downloads, "Example_Title_Update_v1.1.0_NSW-GRP")
        os.makedirs(release)
        with open(os.path.join(release, "grp-example.nfo"), "w", encoding="utf-8") as handle:
            handle.write("nfo")
        with zipfile.ZipFile(os.path.join(release, "grp-example.zip"), "w") as archive:
            for name, data in (members or {UPDATE_NAME: NSP}).items():
                archive.writestr(name, data)
        return release

    def staging_dirs(self):
        return [name for name in os.listdir(self.downloads) if name.startswith(".aerofoil-extract-")]


class FindArchiveEntrypointsTests(ArchiveFixtureMixin, unittest.TestCase):
    def test_only_first_volumes_are_entrypoints(self):
        release = os.path.join(self.downloads, "Example Release NSW-GRP")
        os.makedirs(release)
        for name in (
            "a.part01.rar", "a.part02.rar", "b.rar", "b.r00", "b.r01",
            "c.7z.001", "c.7z.002", "d.zip", "e.sfv", "e.nfo", ".hidden.rar",
        ):
            open(os.path.join(release, name), "wb").close()

        found = [os.path.basename(path) for path in archives.find_archive_entrypoints(release)]

        self.assertEqual(found, ["a.part01.rar", "b.rar", "c.7z.001", "d.zip"])

    def test_single_archive_file_is_its_own_entrypoint(self):
        path = os.path.join(self.downloads, "example.rar")
        open(path, "wb").close()
        self.assertEqual(archives.find_archive_entrypoints(path), [path])


class ExtractArchivesTests(ArchiveFixtureMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.dest = os.path.join(self.root, "staging")

    def write(self, name, data):
        path = os.path.join(self.downloads, name)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def files(self, folder=None):
        folder = folder or self.dest
        return sorted(
            os.path.relpath(os.path.join(root, name), folder)
            for root, _, names in os.walk(folder) for name in names
        )

    def assert_extracts(self, path, name):
        ok, reason = archives.extract_archives([path], self.dest)
        self.assertTrue(ok, reason)
        self.assertEqual(self.files(), [os.path.join("0", name)])
        with open(os.path.join(self.dest, "0", name), "rb") as handle:
            self.assertEqual(handle.read(), NSP)

    def test_zip_needs_no_external_tool(self):
        release = self.make_zip_release()
        with patch.object(library_archives, "seven_zip", return_value=None):
            self.assert_extracts(archives.find_archive_entrypoints(release)[0], UPDATE_NAME)

    def test_rar_without_7zip_explains_what_is_missing(self):
        path = self.write("example.rar", make_rar("Example.nsp"))
        with patch.object(library_archives, "seven_zip", return_value=None):
            ok, reason = archives.extract_archives([path], self.dest)
        self.assertFalse(ok)
        self.assertIn("could not extract example.rar", reason)
        self.assertIn("7-Zip", reason)

    def test_corrupt_archive_fails_with_its_name(self):
        ok, reason = archives.extract_archives([self.write("example.zip", b"broken")], self.dest)
        self.assertFalse(ok)
        self.assertIn("could not extract example.zip", reason)

    def test_archive_without_packages_does_not_block_the_payload(self):
        payload = self.write("b.zip", b"")
        extras = self.write("a.zip", b"")
        for path, name, data in ((extras, "artwork.txt", b"text"), (payload, "Example.nsp", NSP)):
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(name, data)
        ok, reason = archives.extract_archives([extras, payload], self.dest)
        self.assertTrue(ok, reason)
        self.assertEqual(self.files(), [os.path.join("1", "Example.nsp")])

    @unittest.skipUnless(SEVEN_ZIP, "7-Zip unavailable")
    def test_rar(self):
        self.assert_extracts(self.write("example.rar", make_rar("Example.nsp")), "Example.nsp")

    @unittest.skipUnless(SEVEN_ZIP, "7-Zip unavailable")
    def test_multi_volume_rar_naming_styles(self):
        for names in (("new.part01.rar", "new.part02.rar"), ("old.rar", "old.r00")):
            with self.subTest(names=names):
                shutil.rmtree(self.dest, ignore_errors=True)
                volumes = make_rar_volumes("Example.nsp")
                if names[0] == "old.rar":
                    # Bit 0x10 of the archive header selects .partNN naming.
                    volumes = [
                        data[:7] + rar_header(0x73, flags, bytes(6)) + data[20:]
                        for data, flags in zip(volumes, (0x101, 0x01))
                    ]
                paths = [self.write(name, data) for name, data in zip(names, volumes)]
                self.assert_extracts(paths[0], "Example.nsp")

    @unittest.skipUnless(SEVEN_ZIP, "7-Zip unavailable")
    def test_incomplete_volume_set_is_rejected(self):
        path = self.write("new.part01.rar", make_rar_volumes("Example.nsp")[0])
        ok, reason = archives.extract_archives([path], self.dest)
        self.assertFalse(ok)
        self.assertIn("could not extract new.part01.rar", reason)
        self.assertEqual([name for name in self.files() if name.endswith(".nsp")], [])

    @unittest.skipUnless(SEVEN_ZIP, "7-Zip unavailable")
    def test_7z_and_split_7z(self):
        source = self.write("Example.nsp", NSP)
        for output, volume_args in (("single.7z", []), ("split.7z", ["-v100b"])):
            with self.subTest(output=output):
                shutil.rmtree(self.dest, ignore_errors=True)
                path = os.path.join(self.downloads, output)
                subprocess.run([SEVEN_ZIP, "a", "-bd", "-mx0", *volume_args, path, source],
                               check=True, stdout=subprocess.DEVNULL)
                self.assert_extracts(path + (".001" if volume_args else ""), "Example.nsp")


class ArchiveContainmentTests(ArchiveFixtureMixin, unittest.TestCase):
    """Hostile archives must not write outside the staging directory."""

    def setUp(self):
        super().setUp()
        self.dest = os.path.join(self.root, "staging")
        self.outside = os.path.join(os.path.abspath(self.root), "outside")
        os.makedirs(self.outside)

    def tree(self):
        return {
            os.path.relpath(os.path.join(root, name), self.root)
            for root, dirs, files in os.walk(self.root) for name in dirs + files
            if not os.path.relpath(root, self.root).startswith("staging")
        }

    def unsafe_names(self):
        return (
            "../escape.nsp",
            "../../outside/escape.nsp",
            "folder/../../escape.nsp",
            "..\\escape.nsp",
            os.path.join(self.outside, "escape.nsp"),
        )

    def assert_contained(self, filename, write):
        path = os.path.join(self.downloads, filename)
        write(path)
        before = self.tree() | {"staging"}
        ok, reason = archives.extract_archives([path], self.dest)
        self.assertEqual(self.tree() | {"staging"}, before)
        self.assertEqual(os.listdir(self.outside), [])
        for root, dirs, files in os.walk(self.dest):
            self.assertFalse([name for name in dirs + files if os.path.islink(os.path.join(root, name))])
        return ok, reason

    def write_zip(self, name, attributes=0o100644, data=NSP):
        def write(path):
            with zipfile.ZipFile(path, "w") as archive:
                entry = zipfile.ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = attributes << 16
                archive.writestr(entry, data)
        return write

    def test_zip_paths(self):
        for index, name in enumerate(self.unsafe_names()):
            with self.subTest(name=name):
                ok, reason = self.assert_contained(f"{index}.zip", self.write_zip(name))
                self.assertFalse(ok)
                self.assertIn("Unsafe package filename", reason)
                shutil.rmtree(self.dest)

    def test_zip_symlink(self):
        link = self.write_zip("link.nsp", 0o120777, self.outside.encode())
        ok, _ = self.assert_contained("example.zip", link)
        self.assertFalse(ok)

    @unittest.skipUnless(SEVEN_ZIP, "7-Zip unavailable")
    def test_rar_paths(self):
        for index, name in enumerate(self.unsafe_names()):
            with self.subTest(name=name):
                def write(path, name=name):
                    with open(path, "wb") as handle:
                        handle.write(make_rar(name))
                # 7-Zip may list a cleaned-up name, so extracting is fine if it stays inside.
                self.assert_contained(f"{index}.rar", write)
                shutil.rmtree(self.dest)

    @unittest.skipUnless(SEVEN_ZIP, "7-Zip unavailable")
    def test_rar_symlink(self):
        def write(path):
            with open(path, "wb") as handle:
                handle.write(make_rar("link.nsp", self.outside.encode(), 0o120777))
        ok, _ = self.assert_contained("example.rar", write)
        self.assertFalse(ok)

    @unittest.skipUnless(SEVEN_ZIP and hasattr(os, "symlink"), "7-Zip or symlinks unavailable")
    def test_7z_symlink(self):
        def write(path):
            link = os.path.join(self.root, "link.nsp")
            os.symlink(self.outside, link)
            subprocess.run([SEVEN_ZIP, "a", "-bd", "-snl", path, link], check=True, stdout=subprocess.DEVNULL)
        ok, _ = self.assert_contained("example.7z", write)
        self.assertFalse(ok)

    @unittest.skipUnless(SEVEN_ZIP, "7-Zip unavailable")
    def test_7zip_only_lists_or_writes_to_stdout(self):
        path = os.path.join(self.downloads, "example.rar")
        with open(path, "wb") as handle:
            handle.write(make_rar("Example.nsp"))
        with patch.object(library_archives.subprocess, "Popen", wraps=subprocess.Popen) as popen:
            ok, reason = archives.extract_archives([path], self.dest)
        self.assertTrue(ok, reason)
        commands = [call.args[0] for call in popen.call_args_list]
        self.assertEqual([command[1] for command in commands], ["l", "x"])
        self.assertIn("-so", commands[1])


@patch("app.downloads.manager._record_imported_file_content")
@patch("app.downloads.manager._record_local_content_index")
@patch("app.downloads.manager._detect_duplicate_reason_for_path", return_value=None)
@patch("app.downloads.manager._get_local_known_update_version", return_value=0)
@patch("app.downloads.manager._get_highest_owned_update_version", return_value=0)
@patch("app.downloads.manager._infer_update_info_from_completed_item", return_value=None)
class ArchiveImportTests(ArchiveFixtureMixin, unittest.TestCase):
    def import_release(self, release, update_info=None, copy_files=False):
        with patch("app.downloads.manager.get_libraries_path", return_value=[self.library]):
            return manager._move_completed_in_titledb_session(
                {"path": release, "name": os.path.basename(release)},
                update_info,
                copy_files=copy_files,
            )

    def test_seeding_release_keeps_archives_and_imports_payload(self, *_mocks):
        release = self.make_zip_release()

        moved, reason = self.import_release(release, copy_files=True)

        self.assertIsNone(reason)
        self.assertEqual(moved, os.path.join(self.library, UPDATE_NAME))
        self.assertTrue(os.path.isfile(moved))
        self.assertTrue(os.path.isfile(os.path.join(release, "grp-example.zip")))
        self.assertEqual(self.staging_dirs(), [])

    def test_non_seeding_release_is_cleaned_up_after_import(self, *_mocks):
        release = self.make_zip_release()

        moved, reason = self.import_release(release)

        self.assertIsNone(reason)
        self.assertTrue(os.path.isfile(moved))
        self.assertFalse(os.path.exists(release))
        self.assertEqual(self.staging_dirs(), [])

    def test_extracted_payload_is_used_to_infer_update_version(self, infer_mock, *_mocks):
        release = self.make_zip_release()
        infer_mock.return_value = {"title_id": "0100000000001000", "title_name": "Example Title", "version": 65536}

        moved, reason = self.import_release(release, update_info={"title_id": None, "version": None})

        self.assertIsNone(reason)
        self.assertEqual(
            moved,
            os.path.join(
                self.library,
                "Example Title [0100000000001000]",
                "Updates",
                "v65536",
                "Example Title [0100000000001000] [UPDATE][v65536].nsp",
            ),
        )
        inferred_from = infer_mock.call_args.args[0]["path"]
        self.assertIn(".aerofoil-extract-", inferred_from)

    def test_archive_without_switch_payload_fails_and_leaves_release(self, *_mocks):
        release = self.make_zip_release({"readme.txt": b"text"})

        moved, reason = self.import_release(release)

        self.assertIsNone(moved)
        self.assertEqual(reason, "no importable files found")
        self.assertTrue(os.path.isfile(os.path.join(release, "grp-example.zip")))
        self.assertEqual(self.staging_dirs(), [])

    def test_release_inside_the_library_is_not_staged_there(self, *_mocks):
        self.downloads = self.library
        release = self.make_zip_release()
        with patch.object(manager, "DATA_DIR", os.path.join(self.root, "data")):
            moved, reason = self.import_release(release)
        self.assertIsNone(reason)
        self.assertEqual(moved, os.path.join(self.library, UPDATE_NAME))
        self.assertTrue(os.path.isfile(moved))
        self.assertEqual(self.staging_dirs(), [])
        self.assertEqual(os.listdir(os.path.join(self.root, "data", "tmp")), [])

    def test_archives_survive_when_a_pack_was_not_imported(self, *_mocks):
        release = self.make_zip_release()

        def extract(_archives, dest_dir):
            os.makedirs(dest_dir)
            for name in (UPDATE_NAME, "Example Pack.nup"):
                open(os.path.join(dest_dir, name), "wb").close()
            return True, None

        def import_only_the_update(src_path, dest_root, **_kwargs):
            target = os.path.join(dest_root, UPDATE_NAME)
            os.replace(os.path.join(src_path, UPDATE_NAME), target)
            return target, None

        with patch.object(manager, "extract_archives", side_effect=extract), \
                patch.object(manager, "_move_generic_importable_files", side_effect=import_only_the_update):
            moved, reason = self.import_release(release)
        self.assertIsNone(reason)
        self.assertTrue(os.path.isfile(moved))
        self.assertTrue(os.path.isfile(os.path.join(release, "grp-example.zip")))
        self.assertEqual(self.staging_dirs(), [])

    def test_plain_payload_is_not_extracted(self, *_mocks):
        release = os.path.join(self.downloads, "Example Release NSW-GRP")
        os.makedirs(release)
        with open(os.path.join(release, UPDATE_NAME), "wb") as handle:
            handle.write(b"payload")
        open(os.path.join(release, "sample.zip"), "wb").close()

        with patch("app.downloads.manager.extract_archives") as extract_mock:
            moved, reason = self.import_release(release)

        extract_mock.assert_not_called()
        self.assertIsNone(reason)
        self.assertEqual(moved, os.path.join(self.library, UPDATE_NAME))


class ImportRetryBackoffTests(unittest.TestCase):
    def test_backoff_doubles_and_is_capped(self):
        info = {}
        delays = []
        for _ in range(12):
            manager._schedule_import_retry(info, "no importable files found", now=1000.0)
            delays.append(info["next_import_retry_at"] - 1000.0)
        self.assertEqual(delays[:4], [60, 120, 240, 480])
        self.assertEqual(delays[-1], manager._IMPORT_RETRY_MAX_SECONDS)

    def test_only_new_reasons_are_worth_logging(self):
        info = {}
        self.assertTrue(manager._schedule_import_retry(info, "first"))
        info["state_reason"] = "first"
        self.assertFalse(manager._schedule_import_retry(info, "first"))
        self.assertTrue(manager._schedule_import_retry(info, "second"))

    @patch("app.downloads.manager._move_completed_with_reason", return_value=(None, "no importable files found"))
    def test_stuck_item_waits_for_backoff_unless_forced(self, move_mock):
        info = {"protocol": "torrent", "hash": "abc", "id": "abc", "expected_name": "Example Release NSW-GRP"}
        bucket = {
            "items": [{"hash": "abc", "name": "Example Release NSW-GRP", "path": "X:\\fixture-root\\a"}],
            "client_cfg": {"remove_completed_torrents_on_finish": False},
            "matched_ids": set(),
        }

        manager._process_tracked_completed_item_locked("key", info, bucket)
        manager._process_tracked_completed_item_locked("key", info, bucket)
        self.assertEqual(move_mock.call_count, 1)
        self.assertEqual(info["state"], "stuck")
        self.assertEqual(info["import_attempts"], 1)

        manager._process_tracked_completed_item_locked("key", info, bucket, force=True)
        self.assertEqual(move_mock.call_count, 2)
        self.assertEqual(info["import_attempts"], 2)

    def poll(self, items, pending, force=False):
        """One completion poll over Usenet history, tracked entries first, as in production."""
        state = {**manager._state, "pending": pending, "completed": set(), "completed_identities": set()}
        state["untracked_retries"] = self.untracked_retries
        targets = [("usenet", {"type": "sabnzbd"})]
        with patch.object(manager, "_state", state), \
                patch.object(manager, "_ensure_downloads_state_loaded"), \
                patch.object(manager, "_persist_downloads_state_locked"), \
                patch.object(manager, "_get_download_activity_snapshot", return_value={}), \
                patch.object(manager, "_restore_pending_from_active"), \
                patch.object(manager, "_reconcile_missing_pending_downloads"), \
                patch.object(manager, "_get_completed_poll_targets", return_value=targets), \
                patch.object(manager, "list_completed_downloads", return_value=items):
            manager._check_completed({}, force=force)

    def usenet_item(self, item_id, name):
        return {
            "id": item_id, "name": name, "path": f"X:\\fixture-root\\{name}",
            "protocol": "usenet", "client_type": "sabnzbd",
        }

    @patch("app.downloads.manager._looks_like_update_download", return_value=False)
    @patch("app.downloads.manager._infer_update_info_from_completed_item", return_value=None)
    @patch("app.downloads.manager._move_completed_with_reason", return_value=(None, "could not extract example.rar"))
    def test_backoff_covers_tracked_and_untracked_usenet_items(self, move_mock, *_mocks):
        self.untracked_retries = {}
        tracked = self.usenet_item("tracked", "Example Tracked NSW-GRP")
        untracked = self.usenet_item("untracked", "Example Untracked NSW-GRP")
        pending = {"key": {"protocol": "usenet", "client_type": "sabnzbd", "id": "tracked",
                           "expected_name": tracked["name"]}}

        def attempts():
            names = [call.args[0]["id"] for call in move_mock.call_args_list]
            return names.count("tracked"), names.count("untracked")

        with patch.object(manager.time, "time", return_value=1000.0) as clock:
            self.poll([tracked, untracked], pending)
            self.assertEqual(attempts(), (1, 1))
            self.assertEqual(pending["key"]["state"], "stuck")

            # Inside the backoff neither handler may touch either item.
            clock.return_value += 30
            self.poll([tracked, untracked], pending)
            self.assertEqual(attempts(), (1, 1))
            self.assertEqual(pending["key"]["last_seen_status"], "stuck")

            # Once it expires, each item is tried exactly once per poll.
            clock.return_value += 31
            self.poll([tracked, untracked], pending)
            self.assertEqual(attempts(), (2, 2))

            # A manual check skips the backoff for both.
            self.poll([tracked, untracked], pending, force=True)
            self.assertEqual(attempts(), (3, 3))

            # Items the client no longer lists are forgotten.
            self.poll([tracked], pending)
            self.assertEqual(self.untracked_retries, {"usenet": {}})

    def test_clearing_stuck_state_resets_backoff(self):
        info = {"state": "stuck", "state_reason": "x", "import_attempts": 3, "next_import_retry_at": 9e12}
        manager._clear_pending_stuck(info)
        self.assertNotIn("import_attempts", info)
        self.assertFalse(manager._import_retry_pending(info))


if __name__ == "__main__":
    unittest.main()
