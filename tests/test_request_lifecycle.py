import unittest
from types import SimpleNamespace
from unittest.mock import patch

from flask import Flask
from werkzeug.security import generate_password_hash

from app import title_requests
from app.db import TitleRequests, Titles, User, db

TITLE_ID = "0100000000010000"
LIVE_ID = next(iter(title_requests.LIVE_SERVICE_TITLES))


class RequestLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.config.update(TESTING=True, SQLALCHEMY_DATABASE_URI="sqlite:///:memory:")
        db.init_app(self.app)
        self.context = self.app.app_context()
        self.context.push()
        self.addCleanup(self.context.pop)
        db.create_all()
        self.addCleanup(db.drop_all)
        self.addCleanup(db.session.remove)
        self.admin = User(user="admin", password=generate_password_hash("x"), admin_access=True, shop_access=True)
        self.member = User(user="member", password=generate_password_hash("x"), admin_access=False, shop_access=True)
        db.session.add_all([self.admin, self.member])
        db.session.commit()
        for target, value in (("_title_request_users_available", True),):
            patcher = patch.object(title_requests, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(title_requests, "load_settings", return_value={})
        self.settings = patcher.start()
        self.addCleanup(patcher.stop)

    def _status(self):
        return TitleRequests.query.filter_by(title_id=TITLE_ID).one().status

    def test_closed_request_is_reopened(self):
        ok, _, req = title_requests.create_title_request(self.member.id, TITLE_ID)
        req.status = "closed"
        db.session.commit()
        ok, message, _ = title_requests.create_title_request(self.member.id, TITLE_ID)
        self.assertTrue(ok)
        self.assertEqual(message, "Request reopened.")
        self.assertEqual(self._status(), "open")

    def test_denied_request_is_reopened_only_by_an_admin(self):
        _, _, req = title_requests.create_title_request(self.member.id, TITLE_ID)
        req.status = "denied"
        db.session.commit()
        ok, message, _ = title_requests.create_title_request(self.member.id, TITLE_ID)
        self.assertFalse(ok)
        self.assertEqual(message, "This title was declined.")
        self.assertEqual(self._status(), "denied")
        ok, message, req = title_requests.create_title_request(self.admin.id, TITLE_ID)
        self.assertTrue(ok)
        self.assertEqual(self._status(), "open")
        self.assertTrue(title_requests.is_request_approved(req))

    def test_owned_titles_and_live_service_titles_are_refused(self):
        db.session.add(Titles(title_id=TITLE_ID, have_base=True))
        db.session.commit()
        self.assertEqual(title_requests.create_title_request(self.admin.id, TITLE_ID)[1], "Title is already in the library.")
        ok, message, _ = title_requests.create_title_request(self.admin.id, LIVE_ID)
        self.assertFalse(ok)
        self.assertIn("Online-only", message)
        self.settings.return_value = {"downloads": {"request_downloads": {"decline_live_service": False}}}
        self.assertTrue(title_requests.create_title_request(self.admin.id, LIVE_ID)[0])

    def test_close_requests_and_request_states(self):
        title_requests.create_title_request(self.member.id, TITLE_ID)
        title_requests.create_title_request(self.admin.id, "0100000000020000")
        states = title_requests.request_states()
        self.assertEqual(states[TITLE_ID]["status"], "open")
        self.assertFalse(states[TITLE_ID]["approved"])
        self.assertTrue(states["0100000000020000"]["approved"])
        self.assertEqual(title_requests.close_requests([TITLE_ID.lower()]), [TITLE_ID])
        self.assertEqual(title_requests.request_states()[TITLE_ID]["status"], "closed")
        self.assertEqual(title_requests.close_requests([TITLE_ID]), [])

    def test_list_requests_without_limit(self):
        for index in range(3):
            title_requests.create_title_request(self.admin.id, f"01000000000{index}0000")
        self.assertEqual(len(title_requests.list_requests(include_all=True, limit=None)), 3)
        self.assertEqual(len(title_requests.list_requests(include_all=True, limit=2)), 2)


class _FakeUser:
    def __init__(self, user_id=1, is_admin=True):
        self.id = user_id
        self.is_admin = is_admin
        self.is_authenticated = True
        self.max_rating = None

    def has_access(self, access):
        return access in {"shop", "admin", "backup"}


class RequestApiTests(unittest.TestCase):
    def setUp(self):
        try:
            from app.app import app as flask_app
        except ModuleNotFoundError as exc:
            raise unittest.SkipTest(f"Missing dependency: {exc}")
        self.flask_app = flask_app
        self.user = _FakeUser()
        for target, value in (
            ("app.auth.admin_account_created", lambda: True),
            ("app.auth.current_user", self.user),
            ("app.app.current_user", self.user),
        ):
            patcher = patch(target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _call(self, view, path):
        with self.flask_app.test_request_context(path):
            response = view()
        if isinstance(response, tuple):
            response, status = response
        else:
            status = response.status_code
        return response.get_json(), status

    def test_catalog_api_annotates_items(self):
        from app import app as appmod
        items = [{"title_id": TITLE_ID, "name": "Example"}, {"title_id": "0100000000020000", "name": "Other"}]
        with (
            patch.object(appmod.request_catalog, "ensure_catalog", return_value="/tmp/catalog.sqlite3"),
            patch.object(appmod.request_catalog, "query_catalog", return_value=(items, 49)) as query_mock,
            patch("app.app.request_states", return_value={TITLE_ID: {"id": 3, "status": "open", "approved": True}}),
            patch("app.app.db") as db_mock,
            patch("app.app.get_pending_base_title_ids", return_value={"0100000000020000"}),
            patch("app.app._user_rating_cap", return_value=(13, True)),
            patch("app.app.declines_live_service", return_value=False),
        ):
            db_mock.session.query.return_value.filter.return_value.all.return_value = [SimpleNamespace(title_id="0100000000990000")]
            data, status = self._call(appmod.requests_catalog_api, "/api/requests/catalog?genre=RPG&hide_requested=1")
        self.assertEqual(status, 200)
        self.assertEqual(data["total"], 49)
        self.assertEqual(data["pages"], 2)
        self.assertFalse(data["declines_online"])
        self.assertEqual(data["items"][0]["request"], {"id": 3, "status": "open", "approved": True})
        self.assertTrue(data["items"][1]["downloading"])
        self.assertEqual(query_mock.call_args.kwargs["exclude_ids"], {"0100000000990000", TITLE_ID})
        self.assertEqual((query_mock.call_args.kwargs["cap"], query_mock.call_args.kwargs["block_unrated"]), (13, True))
        self.assertEqual(query_mock.call_args.args[1]["genres"], ["RPG"])

    def test_catalog_api_reports_missing_titledb(self):
        from app import app as appmod
        with patch.object(appmod.request_catalog, "ensure_catalog", return_value=None):
            data, status = self._call(appmod.requests_catalog_api, "/api/requests/catalog")
        self.assertEqual(status, 503)
        self.assertFalse(data["success"])

    def test_paged_list_buckets_filters_and_counts(self):
        from app import app as appmod
        rows = []
        for index, (status, approved) in enumerate((("open", False), ("open", True), ("open", True), ("closed", True), ("denied", True))):
            rows.append({"id": index, "created_at": index, "title_id": f"01000000000{index}0000", "title_name": f"Game {index}",
                         "bucket": appmod._request_bucket(status, approved, index == 2), "pipeline": None, "user": None, "requesters": None})
        self.assertEqual([row["bucket"] for row in rows], ["awaiting", "searching", "downloading", "fulfilled", "declined"])
        page, meta = appmod._page_requests(list(rows), {"status": "searching", "page": "1"})
        self.assertEqual([row["id"] for row in page], [1])
        self.assertEqual(meta["counts"], {"awaiting": 1, "searching": 1, "downloading": 1, "fulfilled": 1, "declined": 1, "all": 5})
        page, meta = appmod._page_requests(list(rows), {"q": "game 3", "page": "1"})
        self.assertEqual([row["id"] for row in page], [3])
        page, meta = appmod._page_requests(list(rows), {"page": "2", "page_size": "2", "sort": "oldest"})
        self.assertEqual([row["id"] for row in page], [2, 3])
        self.assertEqual(meta["total"], 5)


if __name__ == "__main__":
    unittest.main()
