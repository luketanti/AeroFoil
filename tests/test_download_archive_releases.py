import os
import shutil
import unittest
import uuid
import zipfile
from unittest.mock import patch

from app.downloads import archives
from app.downloads import manager


REPO_TMP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".tmp")
UPDATE_NAME = "Example Title [0100000000001800][v65536].nsp"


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
            for name, data in (members or {UPDATE_NAME: b"payload"}).items():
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


class ExtractCommandTests(unittest.TestCase):
    def which(self, available):
        return lambda name: f"/usr/bin/{name}" if name in available else None

    def test_rar_prefers_unrar(self):
        with patch("app.downloads.archives.shutil.which", side_effect=self.which({"unrar", "7z"})):
            command = archives._build_extract_command("X:\\fixture-root\\a.rar", "X:\\fixture-root\\out")
        self.assertEqual(command[:2], ["/usr/bin/unrar", "x"])

    def test_rar_falls_back_to_unar_before_7zip(self):
        with patch("app.downloads.archives.shutil.which", side_effect=self.which({"unar", "7z"})):
            command = archives._build_extract_command("a.rar", "out")
        self.assertEqual(command[0], "/usr/bin/unar")
        self.assertIn("-no-directory", command)

    def test_non_rar_uses_7zip_without_prompting_for_a_password(self):
        with patch("app.downloads.archives.shutil.which", side_effect=self.which({"unrar", "7zz"})):
            command = archives._build_extract_command("a.7z", "out")
        self.assertEqual(command[:2], ["/usr/bin/7zz", "x"])
        self.assertIn("-p-", command)
        self.assertIn("-oout", command)


class ExtractArchivesTests(ArchiveFixtureMixin, unittest.TestCase):
    def test_zip_extracts_with_stdlib_when_no_tool_is_installed(self):
        release = self.make_zip_release()
        dest = os.path.join(self.root, "out")
        with patch("app.downloads.archives.shutil.which", return_value=None):
            ok, reason = archives.extract_archives(archives.find_archive_entrypoints(release), dest)
        self.assertTrue(ok, reason)
        self.assertTrue(os.path.isfile(os.path.join(dest, UPDATE_NAME)))

    def test_zip_slip_is_rejected(self):
        release = self.make_zip_release({"../escape.nsp": b"payload"})
        dest = os.path.join(self.root, "out")
        with patch("app.downloads.archives.shutil.which", return_value=None):
            ok, reason = archives.extract_archives(archives.find_archive_entrypoints(release), dest)
        self.assertFalse(ok)
        self.assertIn("unsafe path", reason)
        self.assertFalse(os.path.exists(os.path.join(self.root, "escape.nsp")))

    def test_rar_without_any_extractor_explains_what_is_missing(self):
        path = os.path.join(self.downloads, "example.rar")
        open(path, "wb").close()
        with patch("app.downloads.archives.shutil.which", return_value=None):
            ok, reason = archives.extract_archives([path], os.path.join(self.root, "out"))
        self.assertFalse(ok)
        self.assertIn("needs unrar, unar or 7-Zip", reason)

    def test_failed_tool_reports_its_last_error_line(self):
        path = os.path.join(self.downloads, "example.rar")
        open(path, "wb").close()

        class Result:
            returncode = 3
            stderr = b"progress\nCRC failed in example.nsp\n"

        with patch("app.downloads.archives.shutil.which", return_value="/usr/bin/unrar"), \
                patch("app.downloads.archives.subprocess.run", return_value=Result()):
            ok, reason = archives.extract_archives([path], os.path.join(self.root, "out"))
        self.assertFalse(ok)
        self.assertEqual(reason, "could not extract example.rar: CRC failed in example.nsp")


@patch("app.downloads.archives.shutil.which", return_value=None)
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

    def test_clearing_stuck_state_resets_backoff(self):
        info = {"state": "stuck", "state_reason": "x", "import_attempts": 3, "next_import_retry_at": 9e12}
        manager._clear_pending_stuck(info)
        self.assertNotIn("import_attempts", info)
        self.assertFalse(manager._import_retry_pending(info))


if __name__ == "__main__":
    unittest.main()
