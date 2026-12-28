"""Library organize, cleanup, startup and watcher handling must not lose content."""
import contextlib
import os
import shutil
import unittest
import uuid
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from flask import Flask

from app import library
from app.db import Apps, Files, Libraries, Titles, db, get_libraries_path, remove_missing_files_from_db
from app.file_watcher import Handler

from test_library_scan_recovery import load_function


ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir))
TITLE_ID = "0100000000001000"
UPDATE_ID = "0100000000001800"

BASE_SIG = (TITLE_ID, TITLE_ID, "BASE", 0)
UPDATE_SIG = (TITLE_ID, UPDATE_ID, "UPDATE", 65536)


def make_scratch(test, prefix):
    root = os.path.join(ROOT, ".tmp", f"{prefix}-{uuid.uuid4().hex[:8]}")
    os.makedirs(root)
    test.addCleanup(shutil.rmtree, root, True)
    return root


def touch(path, data=b"x"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)
    return path


class LibraryDbTestCase(unittest.TestCase):
    def setUp(self):
        self.root = make_scratch(self, "library-safety")
        self.library_root = os.path.join(self.root, "games")
        os.makedirs(self.library_root)
        self.app = Flask(__name__)
        self.app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + os.path.join(self.root, "test.db")
        db.init_app(self.app)
        self.ctx = self.app.app_context()
        self.ctx.push()
        db.create_all()

        def cleanup():
            db.session.remove()
            db.engine.dispose()
            self.ctx.pop()

        self.addCleanup(cleanup)
        self.library = Libraries(path=self.library_root)
        self.title = Titles(title_id=TITLE_ID)
        db.session.add_all([self.library, self.title])
        db.session.commit()

    def add_file(self, path, apps, extension="nsp", create=True):
        if create:
            touch(path)
        entry = Files(
            library_id=self.library.id,
            filepath=path,
            filename=os.path.basename(path),
            extension=extension,
            size=1,
            identified=True,
        )
        db.session.add(entry)
        for app in apps:
            app.files.append(entry)
        db.session.commit()
        return entry

    def add_app(self, app_id, app_type, version):
        app = Apps(title_id=self.title.id, app_id=app_id, app_type=app_type,
                   app_version=str(version), owned=True)
        db.session.add(app)
        db.session.commit()
        return app


class OrganizeDuplicateTests(LibraryDbTestCase):
    # organize_* expunges the session, so tests hold plain ids, not ORM objects.
    def setUp(self):
        super().setUp()
        self.base_app_id = self.add_app(TITLE_ID, library.APP_TYPE_BASE, 0).id
        self.update_app_id = self.add_app(UPDATE_ID, library.APP_TYPE_UPD, 65536).id
        self.dest_dir = os.path.join(self.library_root, "Example Title")
        self.dest_path = os.path.join(self.dest_dir, "Example Title.nsp")
        self.source_path = os.path.join(self.library_root, "incoming", "Example Release NSW-GRP.nsp")
        self.dest_entry_id = self.add_file(self.dest_path, [db.session.get(Apps, self.base_app_id)]).id

    def add_source(self, app_ids):
        apps = [db.session.get(Apps, app_id) for app_id in app_ids]
        return self.add_file(self.source_path, apps, create=not os.path.exists(self.source_path)).id

    def app_file_ids(self, app_id):
        db.session.expire_all()
        return [f.id for f in db.session.get(Apps, app_id).files]

    def run_organize(self, func, signatures, **kwargs):
        def signature(path):
            return signatures.get(os.path.normpath(path))

        with patch.object(library.titles_lib, "titledb_session", contextlib.nullcontext), \
                patch.object(library.titles_lib, "get_game_info", return_value={"name": "Example Title"}), \
                patch.object(library, "_get_active_template", return_value=None), \
                patch.object(library, "_build_destination", return_value=(self.dest_dir, "Example Title.nsp")), \
                patch.object(library, "_get_file_signature", side_effect=signature):
            if func is library.organize_files:
                return func([self.source_path], **kwargs)
            return func(**kwargs)

    def check_dry_run_changes_nothing(self, func):
        source_id = self.add_source([self.base_app_id])
        signatures = {self.source_path: {BASE_SIG}, self.dest_path: {BASE_SIG}}
        results = self.run_organize(func, signatures, dry_run=True)
        self.assertTrue(os.path.exists(self.source_path))
        self.assertIn(source_id, self.app_file_ids(self.base_app_id))
        self.assertIsNotNone(db.session.get(Files, source_id))
        self.assertTrue(any("Plan delete duplicate" in d for d in results["details"]))
        self.assertFalse(results.get("mutated", False))

    def test_dry_run_duplicate_changes_nothing_organize_library(self):
        self.check_dry_run_changes_nothing(library.organize_library)

    def test_dry_run_duplicate_changes_nothing_organize_files(self):
        self.check_dry_run_changes_nothing(library.organize_files)

    def test_destination_disappears_during_signature_check(self):
        source_id = self.add_source([self.base_app_id])

        def signature(path):
            if path == self.dest_path:
                os.remove(path)
            return {BASE_SIG}

        self.run_organize(library.organize_files, SimpleNamespace(get=signature))
        self.assertTrue(os.path.isfile(self.source_path))
        self.assertEqual(db.session.get(Files, source_id).filepath, self.source_path)

    def test_duplicate_failure_keeps_original_and_logs_details_privately(self):
        source_id = self.add_source([self.base_app_id])
        signatures = {self.source_path: {BASE_SIG}, self.dest_path: {BASE_SIG}}
        with patch.object(os, "remove", side_effect=PermissionError("fixture failure")), self.assertLogs("main", "ERROR"):
            result = self.run_organize(library.organize_library, signatures, verbose=True)
        self.assertFalse(result["success"])
        self.assertNotIn("fixture failure", str(result))
        self.assertTrue(os.path.isfile(self.source_path))
        self.assertEqual(db.session.get(Files, source_id).filepath, self.source_path)

    def test_change_during_flush_rolls_back_duplicate_cleanup(self):
        source_id = self.add_source([self.base_app_id])
        signatures = {self.source_path: {BASE_SIG}, self.dest_path: {BASE_SIG}}
        flush = db.session.flush

        def change_destination():
            flush()
            touch(self.dest_path, b"changed")

        with patch.object(db.session, "flush", side_effect=change_destination):
            self.run_organize(library.organize_files, signatures)
        self.assertTrue(os.path.isfile(self.source_path))
        self.assertEqual(db.session.get(Files, source_id).filepath, self.source_path)
        self.assertIn(source_id, self.app_file_ids(self.base_app_id))

    def test_unindexed_keeper_gets_its_actual_size(self):
        db.session.delete(db.session.get(Files, self.dest_entry_id))
        db.session.commit()
        touch(self.dest_path, b"existing")
        source_id = self.add_source([self.base_app_id])
        signatures = {self.source_path: {BASE_SIG}, self.dest_path: {BASE_SIG}}
        self.run_organize(library.organize_files, signatures)
        self.assertFalse(os.path.exists(self.source_path))
        row = db.session.get(Files, source_id)
        self.assertEqual(row.filepath, self.dest_path)
        self.assertEqual(row.size, len(b"existing"))

    def test_real_run_full_duplicate_still_removed(self):
        source_id = self.add_source([self.base_app_id])
        signatures = {self.source_path: {BASE_SIG}, self.dest_path: {BASE_SIG, UPDATE_SIG}}
        self.run_organize(library.organize_library, signatures)
        self.assertFalse(os.path.exists(self.source_path))
        self.assertEqual(self.app_file_ids(self.base_app_id), [self.dest_entry_id])
        self.assertIsNone(db.session.get(Files, source_id))
        self.assertTrue(os.path.exists(self.dest_path))

    def check_bundle_kept(self, func):
        source_id = self.add_source([self.base_app_id, self.update_app_id])
        signatures = {self.source_path: {BASE_SIG, UPDATE_SIG}, self.dest_path: {BASE_SIG}}
        self.run_organize(func, signatures)

        self.assertEqual(self.app_file_ids(self.update_app_id), [source_id])
        moved = db.session.get(Files, source_id)
        self.assertIsNotNone(moved)
        self.assertTrue(os.path.exists(moved.filepath))
        self.assertNotEqual(moved.filepath, self.dest_path)
        self.assertTrue(os.path.exists(self.dest_path))

        # Organizing again must not keep renaming it.
        kept_path = self.source_path = moved.filepath
        signatures[kept_path] = {BASE_SIG, UPDATE_SIG}
        self.run_organize(func, signatures)
        db.session.expire_all()
        self.assertEqual(db.session.get(Files, source_id).filepath, kept_path)
        self.assertTrue(os.path.exists(kept_path))

    def test_bundle_kept_when_destination_has_only_base_organize_library(self):
        self.check_bundle_kept(library.organize_library)

    def test_bundle_kept_when_destination_has_only_base_organize_files(self):
        self.check_bundle_kept(library.organize_files)
    def check_case_only_rename(self, func):
        db.session.delete(db.session.get(Files, self.dest_entry_id))
        db.session.commit()
        os.remove(self.dest_path)
        self.source_path = os.path.join(self.dest_dir, "example title.nsp")
        source_id = self.add_source([self.base_app_id])
        # Imported by hard link: the download folder still holds the other link.
        os.link(self.source_path, os.path.join(self.root, "download.nsp"))
        signatures = {self.source_path: {BASE_SIG}, self.dest_path: {BASE_SIG}}

        results = self.run_organize(func, signatures, dry_run=True)
        self.assertEqual(results["details"], [f"Plan move: {self.source_path} -> {self.dest_path}."])
        self.assertEqual(os.listdir(self.dest_dir), ["example title.nsp"])
        self.assertEqual(db.session.get(Files, source_id).filepath, self.source_path)

        results = self.run_organize(func, signatures)
        self.assertEqual((results["moved"], results["errors"]), (1, []))
        self.assertEqual(os.listdir(self.dest_dir), ["Example Title.nsp"])
        self.assertEqual(self.app_file_ids(self.base_app_id), [source_id])
        self.assertEqual(db.session.get(Files, source_id).filepath, self.dest_path)

    def skip_on_case_sensitive_disk(self):
        if not os.path.exists(os.path.join(self.dest_dir, "example title.nsp")):
            self.skipTest("needs a case-insensitive disk; the simulated tests cover the logic")

    def test_case_only_rename_organize_library(self):
        self.skip_on_case_sensitive_disk()
        self.check_case_only_rename(library.organize_library)

    def test_case_only_rename_organize_files(self):
        self.skip_on_case_sensitive_disk()
        self.check_case_only_rename(library.organize_files)

    def test_case_only_rename_simulated_organize_library(self):
        with patch.object(library, "_is_same_entry", return_value=True):
            self.check_case_only_rename(library.organize_library)

    def test_case_only_rename_simulated_organize_files(self):
        with patch.object(library, "_is_same_entry", return_value=True):
            self.check_case_only_rename(library.organize_files)

    def test_same_entry_detection(self):
        other_case = os.path.join(self.dest_dir, "example title.nsp")
        # A case-insensitive disk resolves both spellings but lists only the stored one.
        with patch.object(library.os.path, "exists", return_value=True), \
                patch.object(library.os.path, "samefile", return_value=True):
            self.assertTrue(library._is_same_entry(self.dest_path, other_case))
            other_folder = os.path.join(self.dest_dir.lower(), "Example Title.nsp")
            self.assertTrue(library._is_same_entry(self.dest_path, other_folder))
        for folder in (self.dest_dir, self.library_root):
            link = os.path.join(folder, "Linked Title.nsp")
            os.link(self.dest_path, link)
            self.assertFalse(library._is_same_entry(link, self.dest_path))
        self.assertFalse(library._is_same_entry(self.dest_path, os.path.join(self.dest_dir, "absent.nsp")))

    def check_hard_link_removed(self, func):
        os.makedirs(os.path.dirname(self.source_path))
        os.link(self.dest_path, self.source_path)
        source_id = self.add_source([self.base_app_id])
        self.run_organize(func, {self.source_path: {BASE_SIG}, self.dest_path: {BASE_SIG}})
        self.assertFalse(os.path.exists(self.source_path))
        self.assertTrue(os.path.exists(self.dest_path))
        self.assertIsNone(db.session.get(Files, source_id))
        self.assertEqual(self.app_file_ids(self.base_app_id), [self.dest_entry_id])

    def test_hard_link_of_destination_is_a_duplicate_organize_library(self):
        self.check_hard_link_removed(library.organize_library)

    def test_hard_link_of_destination_is_a_duplicate_organize_files(self):
        self.check_hard_link_removed(library.organize_files)


class UnavailableLibraryTests(LibraryDbTestCase):
    def setUp(self):
        super().setUp()
        self.missing = os.path.join(self.root, "not-mounted")
        missing_library = Libraries(path=self.missing)
        db.session.add(missing_library)
        db.session.commit()
        self.missing_id = missing_library.id
        entry = Files(library_id=self.missing_id, filepath=os.path.join(self.missing, "Example Title.nsp"),
                      filename="Example Title.nsp", identified=False)
        db.session.add(entry)
        app = self.add_app(TITLE_ID, library.APP_TYPE_BASE, 0)
        app.files.append(entry)
        db.session.commit()

    def test_configured_library_missing_at_startup_is_kept(self):
        with patch("app.settings.delete_library_path_from_settings", return_value=(True, [])) as settings_mock:
            library.init_libraries(self.app, MagicMock(), [self.library_root, self.missing])
        settings_mock.assert_not_called()
        self.assertIsNotNone(Libraries.query.filter_by(path=self.missing).first())
        self.assertEqual(Files.query.count(), 1)

    def test_missing_library_dropped_from_settings_is_still_removed(self):
        with patch("app.settings.delete_library_path_from_settings", return_value=(True, [])):
            library.init_libraries(self.app, MagicMock(), [self.library_root])
        self.assertIsNone(Libraries.query.filter_by(path=self.missing).first())
        self.assertEqual(Files.query.count(), 0)

    def test_rebuild_keeps_files_of_unavailable_library(self):
        with patch.object(library.titles_lib, "keys_loaded", return_value=False):
            library.process_library_identification(self.app)
        self.assertEqual(Files.query.count(), 1)
        self.add_file(os.path.join(self.library_root, "deleted.nsp"), [], create=False)
        remove_missing_files_from_db()
        self.assertEqual([f.library_id for f in Files.query.all()], [self.missing_id])
        self.assertTrue(Apps.query.one().owned)

    def test_every_library_is_scanned_and_identified(self):
        second = os.path.join(self.root, "second")
        os.makedirs(second)
        db.session.add(Libraries(path=second))
        db.session.commit()
        visited = []

        def visit(path):
            visited.append(path)
            db.session.commit()
            db.session.expunge_all()

        with patch.object(library.titles_lib, "keys_loaded", return_value=False), \
                patch.object(library, "identify_library_files", side_effect=visit):
            library.process_library_identification(self.app)
        self.assertEqual(visited, [self.library_root, second])

        visited.clear()
        scan = load_function("scan_library", {
            "get_libraries": library.get_libraries, "watcher": MagicMock(),
            "library_available": library.library_available,
            "logger": MagicMock(), "scan_library_path": visit,
        })
        scan()
        self.assertEqual(visited, [self.library_root, second])

    def test_scan_reconciles_watcher_after_mount_returns(self):
        watcher = MagicMock()
        scan_path = MagicMock()
        scan = load_function("scan_library", {
            "get_libraries": library.get_libraries, "watcher": watcher,
            "library_available": library.library_available,
            "logger": MagicMock(), "scan_library_path": scan_path,
        })
        scan()
        watcher.remove_directory.assert_called_once_with(self.missing)
        watcher.add_directory.assert_called_once_with(self.library_root)
        os.mkdir(self.missing)
        scan()
        watcher.add_directory.assert_any_call(self.missing)
        scan_path.assert_any_call(self.missing)

    @patch.dict(os.environ, {"AEROFOIL_REQUIRE_LIBRARY_MARKER": "true"})
    def test_unmounted_directory_without_marker_retains_rows(self):
        from app.library_uploads import destination

        os.mkdir(self.missing)
        touch(os.path.join(self.library_root, ".aerofoil-library"))
        self.assertEqual(get_libraries_path(), [self.library_root])
        with self.assertRaisesRegex(ValueError, "unavailable"):
            destination(self.missing_id)
        library.scan_library_path(self.missing)
        remove_missing_files_from_db()
        self.assertEqual(Files.query.count(), 1)
        touch(os.path.join(self.missing, ".aerofoil-library"))
        self.assertEqual(destination(self.missing_id), self.missing)

    def test_lost_mount_during_scan_keeps_database_entries(self):
        self.add_file(os.path.join(self.library_root, "Example.nsp"), [], create=False)
        with patch.object(library, "library_available", side_effect=[True, False]):
            library.scan_library_path(self.library_root)
        self.assertEqual(Files.query.count(), 2)

    def test_unregistered_scan_never_touches_disk_or_logs_raw_request(self):
        with patch.object(library, "library_available") as available, self.assertLogs("main", "WARNING") as logs:
            library.scan_library_path("unregistered\\nExample")
        available.assert_not_called()
        self.assertNotIn("Example", str(logs.output))

    def test_partial_walk_keeps_database_entries(self):
        self.add_file(os.path.join(self.library_root, "Example.nsp"), [], create=False)

        def failed_walk(root, onerror):
            onerror(PermissionError("fixture"))

        with patch.object(os, "walk", failed_walk), self.assertRaises(PermissionError):
            library.scan_library_path(self.library_root)
        self.assertEqual(Files.query.count(), 2)

    def test_imports_never_target_unavailable_library(self):
        self.assertEqual(get_libraries_path(), [self.library_root])

    def test_upload_does_not_create_unavailable_library(self):
        upload = load_function("upload_library_files", {
            "request": SimpleNamespace(
                form={"upload_id": "example", "library_id": str(self.missing_id)},
                files=SimpleNamespace(getlist=lambda name: [SimpleNamespace(filename="")]),
            ),
            "RequestEntityTooLarge": type("RequestEntityTooLarge", (Exception,), {}),
            "_set_upload_job_stage": MagicMock(), "get_library_path": library.get_library_path,
            "jsonify": lambda value: value, "logger": MagicMock(), "os": os,
            "secure_filename": lambda name: name, "library_available": library.library_available,
        })
        response, status = upload()
        self.assertFalse(response["success"])
        self.assertEqual(status, 500)
        self.assertFalse(os.path.exists(self.missing))


class CleanupKeeperTests(LibraryDbTestCase):
    def test_invalid_replacements_cannot_justify_cleanup(self):
        older = self.add_app(UPDATE_ID, library.APP_TYPE_UPD, 65536)
        newer = self.add_app(UPDATE_ID, library.APP_TYPE_UPD, 131072)
        real = os.path.join(self.library_root, "Example.nsp")
        self.add_file(real, [older])
        for app in (older, newer):
            for kind in ("empty", "directory", "wrong-size", "unidentified"):
                path = os.path.join(self.library_root, f"{kind}-{app.id}.nsz")
                row = self.add_file(path, [app], extension="nsz", create=False)
                if kind == "directory":
                    os.mkdir(path)
                else:
                    touch(path, {"empty": b"", "wrong-size": b"xx"}.get(kind, b"x"))
                if kind == "unidentified":
                    row.identified = False
                    db.session.commit()
        for cleanup in (library.delete_duplicates, library.delete_older_updates):
            with self.subTest(cleanup=cleanup.__name__):
                self.assertEqual(cleanup()["deleted"], 0)
                self.assertTrue(os.path.isfile(real))

    def test_duplicate_alias_never_deletes_the_physical_file(self):
        app = self.add_app(TITLE_ID, library.APP_TYPE_BASE, 0)
        real = os.path.join(self.library_root, "Example.nsp")
        alias = os.path.join(self.library_root, "EXAMPLE.nsp")
        self.add_file(real, [app])
        self.add_file(alias, [app], create=False)
        if os.path.exists(alias):
            self.assertTrue(library._is_same_entry(alias, real))
            self.assertEqual(library.delete_duplicates()["deleted"], 0)
        else:
            touch(alias)
            with patch.object(library, "_is_same_entry", return_value=True):
                self.assertEqual(library.delete_duplicates()["deleted"], 0)
        self.assertTrue(os.path.isfile(real))

    def test_cleanup_rechecks_keeper_before_removing_each_copy(self):
        older = self.add_app(UPDATE_ID, library.APP_TYPE_UPD, 65536)
        newer = self.add_app(UPDATE_ID, library.APP_TYPE_UPD, 131072)
        real = os.path.join(self.library_root, "Example.nsp")
        self.add_file(real, [older])
        duplicate = self.add_file(os.path.join(self.library_root, "Example.nsz"), [older], extension="nsz")
        latest = self.add_file(os.path.join(self.library_root, "Newer.nsp"), [newer])
        original = library._usable_copy
        for cleanup, keeper in ((library.delete_duplicates, duplicate), (library.delete_older_updates, latest)):
            calls = []

            def disappears(entry):
                if entry.id == keeper.id:
                    calls.append(entry.id)
                    if len(calls) == 2:
                        os.remove(entry.filepath)
                return original(entry)

            with self.subTest(cleanup=cleanup.__name__), patch.object(library, "_usable_copy", disappears):
                self.assertEqual(cleanup()["deleted"], 0)
                self.assertEqual(len(calls), 2)
                self.assertTrue(os.path.isfile(real))

    def test_duplicates_keep_the_copy_that_exists(self):
        app = self.add_app(TITLE_ID, library.APP_TYPE_BASE, 0)
        self.add_file(os.path.join(self.library_root, "Example Title.nsz"), [app], extension="nsz", create=False)
        real_path = os.path.join(self.library_root, "Example Title.nsp")
        self.add_file(real_path, [app])

        results = library.delete_duplicates()

        self.assertEqual(results["deleted"], 0)
        self.assertTrue(os.path.exists(real_path))

    def check_older_update_kept(self, newer_files):
        older = self.add_app(UPDATE_ID, library.APP_TYPE_UPD, 65536)
        newer = self.add_app(UPDATE_ID, library.APP_TYPE_UPD, 131072)
        older_path = os.path.join(self.library_root, "Example Title [v65536].nsp")
        self.add_file(older_path, [older])
        for filename, create in newer_files:
            self.add_file(os.path.join(self.library_root, filename), [newer],
                          extension=filename.rsplit(".", 1)[-1], create=create)

        results = library.delete_older_updates()

        self.assertEqual(results["deleted"], 0)
        self.assertTrue(os.path.exists(older_path))

    def test_older_update_kept_when_newer_file_is_missing(self):
        self.check_older_update_kept([("Example Title [v131072].nsp", False)])

    def test_older_update_kept_when_only_a_nup_of_the_newer_exists(self):
        self.check_older_update_kept([("Example Title [v131072].nsp", False), ("Example Title [v131072].nup", True)])

    def test_older_updates_still_delete_real_older_copy(self):
        older = self.add_app(UPDATE_ID, library.APP_TYPE_UPD, 65536)
        newer = self.add_app(UPDATE_ID, library.APP_TYPE_UPD, 131072)
        older_path = os.path.join(self.library_root, "Example Title [v65536].nsp")
        newer_path = os.path.join(self.library_root, "Example Title [v131072].nsp")
        self.add_file(older_path, [older])
        self.add_file(newer_path, [newer])

        results = library.delete_older_updates()

        self.assertEqual(results["deleted"], 1)
        self.assertFalse(os.path.exists(older_path))
        self.assertTrue(os.path.exists(newer_path))


class WatcherLibraryMatchTests(unittest.TestCase):
    def test_nested_library_wins_with_mixed_separators(self):
        handler = Handler(lambda events: None)
        handler.add_directory("X:/fixture-root")
        handler.add_directory("X:/fixture-root/child")
        event = SimpleNamespace(src_path=os.path.join("X:/fixture-root", "child", "Example.nsp"))
        with patch.object(handler, "collect_event") as collect:
            handler.on_any_event(event)
        collect.assert_called_once_with(event, "X:/fixture-root/child")

    def test_event_is_attributed_to_the_library_that_contains_it(self):
        games = os.path.join(ROOT, ".tmp", "fixture-root", "games")
        games2 = games + "2"
        handler = Handler(lambda events: None)
        handler.add_directory(games)
        handler.add_directory(games2)
        for directory in (games, games2):
            event = SimpleNamespace(src_path=os.path.join(directory, "Example Title.nsp"))
            with patch.object(handler, "collect_event") as collect_mock:
                handler.on_any_event(event)
            collect_mock.assert_called_once_with(event, directory)


if __name__ == "__main__":
    unittest.main()
