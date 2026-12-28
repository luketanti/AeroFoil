import unittest
from contextlib import nullcontext
from unittest.mock import patch

from flask import Flask

from app import app as routes
from app import library


class LibraryCompletenessTests(unittest.TestCase):
    BASE = "0100000000001000"
    UPDATE = "0100000000001800"
    DLC = "0100000000002001"

    def setUp(self):
        self.app = Flask(__name__)
        self.app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite://"
        library.db.init_app(self.app)
        context = self.app.app_context()
        context.push()
        self.addCleanup(context.pop)
        library.db.create_all()
        root = library.Libraries(path="fixture-root")
        library.db.session.add(root)
        library.db.session.flush()
        self.root_id = root.id
        self.add_app(self.BASE, "BASE", 0, owned=True)
        for name in ("post_library_change", "invalidate_library_cache_state_token"):
            self.enterContext(patch.object(routes, name))

    def add_app(self, app_id, kind, version, owned=False, ignored=False):
        title = library.Titles.query.first() or library.Titles(title_id=self.BASE)
        files = []
        if owned:
            name = f"Example-{app_id}-{version}.nsp"
            files.append(library.Files(library_id=self.root_id, filepath=name, filename=name, identified=True))
        library.db.session.add(library.Apps(
            title=title, app_id=app_id, app_version=str(version), app_type=kind,
            owned=owned, ignored=ignored, files=files,
        ))
        library.db.session.commit()

    def assert_status(self, current, complete):
        title = library.Titles.query.one()
        self.assertTrue(title.have_base)
        self.assertEqual(title.up_to_date, current)
        self.assertEqual(title.complete, complete)

    def toggle(self, app_id, kind, ignored, version=0):
        payload = dict(app_id=app_id, app_type=kind, version=version, ignored=ignored)
        with self.app.test_request_context("/", method="POST", json=payload):
            response = routes.set_ignored_library_content_api.__wrapped__()
        self.assertTrue(response.get_json()["success"])

    def test_addon_library_matches_ownership_and_ignored_versions(self):
        from app.addon_api import Library
        self.add_app(self.UPDATE, "UPDATE", 65536, owned=True)
        self.add_app(self.UPDATE, "UPDATE", 196608, ignored=True)
        self.add_app(self.DLC, "DLC", 0, owned=True)
        self.add_app(self.DLC, "DLC", 1)
        self.add_app(self.DLC, "DLC", 2, ignored=True)
        library.update_titles()
        self.enterContext(patch("app.titles.load_titledb", return_value=True))
        self.enterContext(patch("app.titles.release_titledb"))
        self.enterContext(patch("app.titles.get_game_info", return_value={"name": "Example Title"}))
        self.enterContext(patch("app.titles.get_all_existing_versions",
                                return_value=[{"version": 131072}, {"version": 196608}]))
        api = Library()
        self.assertEqual(api.get_libraries(), [{"id": self.root_id, "path": "fixture-root"}])
        self.assertEqual(api.get_titles()[0]["title_id"], self.BASE)
        self.assertEqual(api.get_title(self.BASE)["metadata"]["name"], "Example Title")
        self.assertIsNone(api.get_title("0100AAAA00000000"))
        self.assertEqual(len(api.get_files(self.BASE)), 3)
        self.assertEqual(len(api.get_installed_versions(self.BASE)), 3)
        self.assertEqual(api.get_missing_updates()[0]["version"], 131072)
        self.assertEqual(api.get_missing_dlc(), [{
            "title_id": self.BASE, "app_id": self.DLC, "name": "Example Title",
            "version": 1, "owned_version": 0,
        }])
        self.toggle(self.DLC, "DLC", True, version=1)
        self.assertEqual(api.get_missing_dlc(), [])

    def test_ignore_and_restore_survive_rebuild_without_changing_ownership(self):
        self.add_app(self.UPDATE, "UPDATE", 65536)
        self.add_app(self.DLC, "DLC", 0)
        library.update_titles()
        self.assert_status(False, False)
        self.toggle(self.UPDATE, "UPDATE", True, 65536)
        self.assert_status(True, False)
        self.toggle(self.DLC, "DLC", True)
        library.update_titles()
        self.assert_status(True, True)
        self.assertEqual(library.Apps.query.filter_by(owned=True).count(), 1)
        self.toggle(self.UPDATE, "UPDATE", False, 65536)
        self.assert_status(False, True)
        self.toggle(self.DLC, "DLC", False)
        self.assert_status(False, False)

    def test_ignored_versions_do_not_hide_other_missing_content(self):
        self.add_app(self.UPDATE, "UPDATE", 65536, owned=True)
        self.add_app(self.UPDATE, "UPDATE", 131072)
        self.add_app(self.UPDATE, "UPDATE", 196608, ignored=True)
        self.add_app(self.DLC, "DLC", 0, ignored=True)
        self.add_app("0100000000002002", "DLC", 0)
        library.update_titles()
        self.assert_status(False, False)
        self.toggle(self.UPDATE, "UPDATE", True, 131072)
        self.assert_status(True, False)

    @patch.object(routes.titles, "get_game_info", return_value={"name": "Example Title"})
    @patch.object(routes.titles, "get_all_app_existing_versions", return_value=[0, 65536])
    def test_bulk_ignore_and_restore_with_an_older_owned_dlc(self, versions, info):
        self.add_app(self.DLC, "DLC", 0, owned=True)
        self.add_app(self.DLC, "DLC", 65536)
        library.update_titles()

        def check_details(ignored):
            self.assert_status(True, ignored)
            title = library.Titles.query.one()
            items, complete = routes._build_title_details_dlc_items(title.id, self.BASE)
            self.assertEqual(complete, ignored)
            self.assertEqual(items[0]["ignored"], ignored)
            self.assertTrue(items[0]["owned"])
            self.assertEqual(items[0]["owned_version"], 0)

        check_details(False)
        with self.app.test_request_context("/", method="POST", json={"title_id": self.BASE}):
            response = routes.ignore_missing_library_dlc_api.__wrapped__()
        self.assertEqual(response.get_json()["updated"], 1)
        check_details(True)
        self.toggle(self.DLC, "DLC", False)
        check_details(False)

    def test_browse_filters_and_version_zero_dlc(self):
        self.add_app(self.UPDATE, "UPDATE", 65536, ignored=True)
        self.add_app(self.DLC, "DLC", 0)
        library.update_titles()
        self.enterContext(patch.object(routes, "_user_rating_cap", return_value=(None, True)))
        self.enterContext(patch.object(routes, "_get_discovery_sections", return_value=([], [])))
        self.enterContext(patch.object(routes, "_get_cached_library_genres", return_value=[]))
        self.enterContext(patch.object(routes.titles, "titledb_session", side_effect=lambda: nullcontext(False)))

        def browse(filters):
            with self.app.test_request_context("/api/titles?sort=size_desc&" + filters):
                return routes.get_all_titles_api.__wrapped__().get_json()["games"]

        games = browse("types=DLC&updates=outdated")
        self.assertEqual(len(games), 1)
        self.assertFalse(games[0]["has_latest_version"])
        self.assertEqual(browse("types=DLC&updates=up_to_date"), [])
        self.assertEqual(len(browse("types=BASE&completion=missing_dlc")), 1)
        self.toggle(self.DLC, "DLC", True)
        games = browse("types=BASE&updates=up_to_date&completion=complete")
        self.assertEqual(len(games), 1)
        self.assertTrue(games[0]["has_all_dlcs"])
        self.assertTrue(games[0]["version"][0]["ignored"])

    def test_cached_versions_retain_ignore_flags_and_actual_ownership(self):
        self.add_app(self.UPDATE, "UPDATE", 0)
        self.add_app(self.UPDATE, "UPDATE", 65536, ignored=True)
        self.add_app(self.DLC, "DLC", 0, owned=True)
        self.add_app(self.DLC, "DLC", 65536, ignored=True)
        library.update_titles()
        self.assert_status(True, True)
        self.enterContext(patch.object(library, "LIBRARY_CACHE_FILE", ".tmp/example-unused-cache.json"))
        self.enterContext(patch.object(library, "is_library_unchanged", return_value=False))
        self.enterContext(patch.object(library, "save_library_to_disk"))
        self.enterContext(patch.object(library, "get_library_cache_state_token", return_value="example"))
        self.enterContext(patch.object(routes.titles, "titledb_session", return_value=nullcontext()))
        self.enterContext(patch.object(routes.titles, "get_game_info", return_value={"name": "Example Title"}))
        self.enterContext(patch.object(routes.titles, "get_all_existing_versions", return_value=[]))
        games = {game["app_id"]: game for game in library.generate_library()}
        for app_id in (self.BASE, self.DLC):
            self.assertTrue(games[app_id]["has_latest_version"])
            newest = games[app_id]["version"][0]
            self.assertTrue(newest["ignored"])
            self.assertFalse(newest["owned"])
