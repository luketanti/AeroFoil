import os
import shutil
import tempfile
import time
import unittest
from unittest.mock import patch

import app.downloads.manager as downloads_manager
from app.settings import _normalize_download_settings


def _touch(path, age_seconds=0):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(b"x")
    if age_seconds:
        stamp = time.time() - age_seconds
        os.utime(path, (stamp, stamp))


class UnpackerrSettingsTests(unittest.TestCase):
    def test_defaults_disable_unpackerr(self):
        torrent = _normalize_download_settings({})["torrent_client"]
        self.assertFalse(torrent["wait_for_unpackerr"])
        self.assertEqual(torrent["unpackerr_timeout_minutes"], 60)
        self.assertNotIn("unpackerr_output_suffix", torrent)

    def test_invalid_values_are_normalized(self):
        torrent = _normalize_download_settings({
            "torrent_client": {
                "wait_for_unpackerr": True,
                "unpackerr_timeout_minutes": 0,
            }
        })["torrent_client"]
        self.assertTrue(torrent["wait_for_unpackerr"])
        self.assertEqual(torrent["unpackerr_timeout_minutes"], 1)


class PrepareUnpackerrImportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = {"wait_for_unpackerr": True, "unpackerr_timeout_minutes": 60}

    def _path(self, *parts):
        return os.path.join(self.tmp.name, *parts)

    def test_archive_only_download_waits(self):
        _touch(self._path("Game", "game.rar"), age_seconds=600)
        info = {}
        item = {"path": self._path("Game"), "hash": "abc"}
        result, waiting = downloads_manager._prepare_unpackerr_import(info, item, self.cfg)
        self.assertTrue(waiting)
        self.assertEqual(info["state"], "waiting_for_extraction")
        self.assertIn("unpackerr_wait_since", info)

    def test_settled_extracted_output_is_used(self):
        _touch(self._path("Game", "game.rar"), age_seconds=600)
        _touch(self._path("Game_unpackerred", "game.nsp"), age_seconds=600)
        info = {"state": "waiting_for_extraction", "unpackerr_wait_since": time.time()}
        item = {"path": self._path("Game"), "hash": "abc"}
        result, waiting = downloads_manager._prepare_unpackerr_import(info, item, self.cfg)
        self.assertFalse(waiting)
        self.assertEqual(result["path"], self._path("Game_unpackerred"))
        self.assertEqual(result["hash"], "abc")
        self.assertNotIn("unpackerr_wait_since", info)
        self.assertEqual(info["state"], "queued")

    def test_fresh_extracted_output_keeps_waiting(self):
        _touch(self._path("Game", "game.rar"), age_seconds=600)
        _touch(self._path("Game_unpackerred", "game.nsp"))
        info = {}
        item = {"path": self._path("Game")}
        _, waiting = downloads_manager._prepare_unpackerr_import(info, item, self.cfg)
        self.assertTrue(waiting)

    def test_extraction_log_marks_output_as_settled(self):
        _touch(self._path("Game", "game.rar"), age_seconds=600)
        _touch(self._path("Game_unpackerred", "game.nsp"))
        _touch(self._path("Game_unpackerred", "_unpackerred.game.rar.txt"))
        item = {"path": self._path("Game")}
        result, waiting = downloads_manager._prepare_unpackerr_import({}, item, self.cfg)
        self.assertFalse(waiting)
        self.assertEqual(result["path"], self._path("Game_unpackerred"))

    def test_move_back_output_inside_download_folder(self):
        _touch(self._path("Game", "game.rar"), age_seconds=600)
        _touch(self._path("Game", "game.nsp"), age_seconds=600)
        item = {"path": self._path("Game")}
        result, waiting = downloads_manager._prepare_unpackerr_import({}, item, self.cfg)
        self.assertFalse(waiting)
        self.assertEqual(result["path"], self._path("Game"))

    def test_download_without_archives_is_untouched(self):
        _touch(self._path("Game", "game.nsp"))
        item = {"path": self._path("Game")}
        result, waiting = downloads_manager._prepare_unpackerr_import({}, item, self.cfg)
        self.assertFalse(waiting)
        self.assertIs(result, item)

    def test_timeout_marks_download_stuck(self):
        _touch(self._path("Game", "game.rar"), age_seconds=600)
        info = {"unpackerr_wait_since": time.time() - 7200}
        item = {"path": self._path("Game")}
        _, waiting = downloads_manager._prepare_unpackerr_import(info, item, self.cfg)
        self.assertTrue(waiting)
        self.assertEqual(info["state"], "stuck")
        self.assertIn("Unpackerr", info["state_reason"])


class LoneArchiveUnpackerrTests(unittest.TestCase):
    """A torrent that is a single .rar file. Unpackerr renames "<name>.rar_unpackerred" to "<name>"."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = {"wait_for_unpackerr": True, "unpackerr_timeout_minutes": 60}
        self.archive = os.path.join(self.tmp.name, "Game (Update 1.3.1).rar")
        self.temp_dir = self.archive + downloads_manager.UNPACKERR_OUTPUT_SUFFIX
        self.renamed_dir = os.path.join(self.tmp.name, "Game (Update 1.3.1)")
        self.log_name = "_unpackerred.Game (Update 1.3.1).rar.txt"
        _touch(self.archive, age_seconds=600)

    def test_renamed_output_is_imported(self):
        _touch(os.path.join(self.renamed_dir, "game.nsp"), age_seconds=600)
        _touch(os.path.join(self.renamed_dir, self.log_name))
        info = {"state": "waiting_for_extraction"}
        result, waiting = downloads_manager._prepare_unpackerr_import(info, {"path": self.archive}, self.cfg)
        self.assertFalse(waiting)
        self.assertEqual(result["path"], self.renamed_dir)
        self.assertEqual(info["state"], "queued")

    def test_same_name_folder_without_log_is_ignored(self):
        _touch(os.path.join(self.renamed_dir, "other.nsp"), age_seconds=600)
        info = {}
        result, waiting = downloads_manager._prepare_unpackerr_import(info, {"path": self.archive}, self.cfg)
        self.assertTrue(waiting)
        self.assertEqual(result["path"], self.archive)

    def test_waits_while_rename_is_pending(self):
        _touch(os.path.join(self.temp_dir, "game.nsp"), age_seconds=600)
        _touch(os.path.join(self.temp_dir, self.log_name))
        info = {}
        _, waiting = downloads_manager._prepare_unpackerr_import(info, {"path": self.archive}, self.cfg)
        self.assertTrue(waiting)
        self.assertEqual(info["state_reason"], "Unpackerr is moving extracted files")

    def test_waits_while_files_are_being_moved(self):
        _touch(os.path.join(self.renamed_dir, self.log_name), age_seconds=600)
        _touch(os.path.join(self.temp_dir, "game.nsp"), age_seconds=600)
        info = {}
        _, waiting = downloads_manager._prepare_unpackerr_import(info, {"path": self.archive}, self.cfg)
        self.assertTrue(waiting)
        self.assertEqual(info["state_reason"], "Unpackerr is moving extracted files")

    def test_temp_folder_is_used_when_unpackerr_did_not_rename(self):
        _touch(os.path.join(self.temp_dir, "game.nsp"), age_seconds=600)
        _touch(os.path.join(self.temp_dir, self.log_name), age_seconds=600)
        result, waiting = downloads_manager._prepare_unpackerr_import({}, {"path": self.archive}, self.cfg)
        self.assertFalse(waiting)
        self.assertEqual(result["path"], self.temp_dir)

    def test_cleanup_removes_renamed_output_but_not_archive(self):
        _touch(os.path.join(self.renamed_dir, "game.nsp"))
        _touch(os.path.join(self.renamed_dir, self.log_name))
        library_file = os.path.join(self.tmp.name, "games", "game.nsp")
        _touch(library_file)
        downloads_manager._cleanup_unpackerr_output(self.renamed_dir, self.archive, [library_file])
        self.assertFalse(os.path.exists(self.renamed_dir))
        self.assertTrue(os.path.isfile(self.archive))

    def test_cleanup_keeps_same_name_folder_without_log(self):
        _touch(os.path.join(self.renamed_dir, "game.nsp"))
        library_file = os.path.join(self.tmp.name, "games", "game.nsp")
        _touch(library_file)
        downloads_manager._cleanup_unpackerr_output(self.renamed_dir, self.archive, [library_file])
        self.assertTrue(os.path.isdir(self.renamed_dir))


class CleanupUnpackerrOutputTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.download = self._path("downloads", "Game")
        self.output = self.download + downloads_manager.UNPACKERR_OUTPUT_SUFFIX
        _touch(os.path.join(self.download, "game.rar"))

    def _path(self, *parts):
        return os.path.join(self.tmp.name, *parts)

    def _library_file(self, name):
        path = self._path("games", name)
        _touch(path)
        return path

    def test_removes_output_after_full_import(self):
        _touch(os.path.join(self.output, "base.nsp"))
        _touch(os.path.join(self.output, "update.nsp"))
        _touch(os.path.join(self.output, "_unpackerred.Game.txt"))
        moved = [self._library_file("base.nsp"), self._library_file("update.nsp")]
        downloads_manager._cleanup_unpackerr_output(self.output, self.download, moved)
        self.assertFalse(os.path.exists(self.output))
        self.assertTrue(os.path.exists(os.path.join(self.download, "game.rar")))
        self.assertTrue(all(os.path.exists(path) for path in moved))

    def test_keeps_output_after_partial_import(self):
        _touch(os.path.join(self.output, "base.nsp"))
        _touch(os.path.join(self.output, "update.nsp"))
        moved = [self._library_file("update.nsp")]
        downloads_manager._cleanup_unpackerr_output(self.output, self.download, moved)
        self.assertTrue(os.path.isdir(self.output))

    def test_keeps_output_when_library_file_is_missing(self):
        _touch(os.path.join(self.output, "base.nsp"))
        downloads_manager._cleanup_unpackerr_output(self.output, self.download, [self._path("games", "missing.nsp")])
        self.assertTrue(os.path.isdir(self.output))

    def test_never_removes_the_download_folder(self):
        _touch(os.path.join(self.download, "base.nsp"))
        moved = [self._library_file("base.nsp")]
        downloads_manager._cleanup_unpackerr_output(self.download, self.download, moved)
        self.assertTrue(os.path.isdir(self.download))

    def test_ignores_folders_that_are_not_the_unpackerr_output(self):
        other = self._path("downloads", "Other_unpackerred")
        _touch(os.path.join(other, "base.nsp"))
        moved = [self._library_file("base.nsp")]
        downloads_manager._cleanup_unpackerr_output(other, self.download, moved)
        self.assertTrue(os.path.isdir(other))


@patch("app.downloads.manager._state", {"pending": {}, "completed": set(), "completed_identities": set()})
class ProcessCompletedWithUnpackerrTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.download = os.path.join(self.tmp.name, "downloads", "Game")
        self.output = self.download + downloads_manager.UNPACKERR_OUTPUT_SUFFIX
        self.library = os.path.join(self.tmp.name, "games")
        _touch(os.path.join(self.download, "game.rar"), age_seconds=600)
        _touch(os.path.join(self.output, "base.nsp"), age_seconds=600)
        os.makedirs(self.library)
        self.bucket = {
            "client_cfg": {"wait_for_unpackerr": True, "remove_completed_torrents_on_finish": False},
            "items": [{"hash": "abc", "name": "Game", "path": self.download}],
            "matched_ids": set(),
        }
        self.info = {"protocol": "torrent", "hash": "abc", "expected_name": "Game"}

    def _copy_to_library(self, item, *_args, **_kwargs):
        dest = os.path.join(self.library, "base.nsp")
        shutil.copy2(os.path.join(item["path"], "base.nsp"), dest)
        return dest, None

    def test_successful_import_removes_unpackerr_output(self):
        with patch("app.downloads.manager._move_completed_with_reason", side_effect=self._copy_to_library) as move_mock:
            downloads_manager._state["pending"]["key"] = self.info
            moved = downloads_manager._process_tracked_completed_item_locked("key", self.info, self.bucket)
        self.assertEqual(move_mock.call_args.args[0]["path"], self.output)
        self.assertEqual(moved, [os.path.join(self.library, "base.nsp")])
        self.assertFalse(os.path.exists(self.output))
        self.assertTrue(os.path.exists(os.path.join(self.download, "game.rar")))

    def test_failed_import_keeps_unpackerr_output(self):
        with patch("app.downloads.manager._move_completed_with_reason", return_value=(None, "move failed")):
            downloads_manager._state["pending"]["key"] = self.info
            moved = downloads_manager._process_tracked_completed_item_locked("key", self.info, self.bucket)
        self.assertEqual(moved, [])
        self.assertTrue(os.path.isdir(self.output))

    def test_duplicate_keeps_unpackerr_output(self):
        with patch("app.downloads.manager._move_completed_with_reason", return_value=(None, "duplicate: already in library")), \
                patch("app.downloads.manager._track_duplicate_locked"):
            downloads_manager._state["pending"]["key"] = self.info
            moved = downloads_manager._process_tracked_completed_item_locked("key", self.info, self.bucket)
        self.assertEqual(moved, [])
        self.assertTrue(os.path.isdir(self.output))


if __name__ == "__main__":
    unittest.main()
