import json
import os
import tempfile
import unittest
from unittest.mock import patch

from werkzeug.datastructures import MultiDict

from app import catalog


def _title(title_id, name, region="US", categories=("Action",), release="20200115", players=1, rating=10,
           size=1_000_000_000, languages=("en",), publisher="Example Pub", demo=False):
    return {
        "id": title_id, "name": name, "region": region, "category": list(categories), "releaseDate": release,
        "numberOfPlayers": players, "rating": rating, "size": size, "languages": list(languages),
        "publisher": publisher, "isDemo": demo,
    }


FIXTURE = {
    "1": _title("0100000000010000", "Alpha Quest", categories=("Adventure", "RPG"), release="20190301", players=1, rating=10, size=5_000_000_000),
    "2": _title("0100000000020000", "Beta Racers", categories=("Racing", "Multiplayer"), release="20220610", players=4, rating=6, size=2_000_000_000, publisher="Speedy Co"),
    "3": _title("0100000000030000", "Gamma Blaster", categories=("Shooter",), release="20240101", players=2, rating=17, size=9_000_000_000),
    "4": _title("0100000000040000", "ガンマ ブラスター", region="JP", categories=("シューティング",), release="20240101", languages=("ja",)),
    "5": _title("0100000000050000", "Delta Party", region="GB", categories=("Party",), release="20180101", players=8, rating=3),
    "6": _title("0100000000060000", "StreamTube", categories=("Video",), rating=None),
    "7": _title("0100000000070000", "Alpha Quest Demo", demo=True),
    "8": _title("0100000000011001", "Alpha Quest Extra Pack"),
    "9": _title("0100000000080800", "Some Update"),
    "10": {"id": "0100000000090000", "size": 100},
    "11": _title("0400000000100000", "System Thing"),
    "12": _title("0100000000110000", "Epsilon Fight", categories=(), release="", players=None, rating=None),
}


class CatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.source = os.path.join(cls.tmp.name, "titles.US.en.json")
        with open(cls.source, "w", encoding="utf-8") as handle:
            json.dump(FIXTURE, handle)
        cls.index = os.path.join(cls.tmp.name, "catalog.index.sqlite3")
        catalog.ensure_catalog(cls.index, cls.source)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _query(self, page_size=50, exclude_ids=(), cap=None, block_unrated=False, **args):
        filters = catalog.parse_filters(MultiDict(args))
        return catalog.query_catalog(self.index, filters, exclude_ids=exclude_ids, cap=cap, block_unrated=block_unrated, page_size=page_size)

    def _ids(self, **args):
        items, _ = self._query(**args)
        return [item["title_id"] for item in items]

    def test_only_named_non_demo_base_titles_are_listed(self):
        ids = self._ids(region="all", hide_apps="0")
        self.assertEqual(sorted(ids), [
            "0100000000010000", "0100000000020000", "0100000000030000", "0100000000040000",
            "0100000000050000", "0100000000060000", "0100000000110000",
        ])

    def test_unflagged_demo_and_trial_builds_are_skipped(self):
        for name in ("Example Title Demo for KIOSK", "Example Title Special Trial", "Example Title (TRIAL VERSION)", "【体験版】Example Title"):
            self.assertIsNone(catalog.catalog_row(_title("0100000000120000", name)), name)
        for name in ("Example Kiosk", "Example Trial Bike", "Example Demolition"):
            self.assertIsNotNone(catalog.catalog_row(_title("0100000000120000", name)), name)

    def test_region_defaults_to_us_and_can_widen(self):
        self.assertNotIn("0100000000050000", self._ids())
        self.assertIn("0100000000050000", self._ids(region="en"))
        self.assertNotIn("0100000000040000", self._ids(region="en"))
        self.assertIn("0100000000040000", self._ids(region="all"))

    def test_localized_genres_are_canonical(self):
        items, _ = self._query(region="all", q="0100000000040000")
        self.assertEqual(items[0]["genres"], ["Shooter"])
        self.assertEqual(catalog.canonical_genres([]), ["Other"])
        self.assertEqual(catalog.canonical_genres(["Updates"]), ["Other"])

    def test_apps_hidden_by_default(self):
        self.assertNotIn("0100000000060000", self._ids())
        self.assertIn("0100000000060000", self._ids(hide_apps="0"))

    def test_genre_any_and_all(self):
        self.assertEqual(sorted(self._ids(genre=["RPG", "Racing"])), ["0100000000010000", "0100000000020000"])
        self.assertEqual(self._ids(genre=["Adventure", "RPG"], genre_mode="all"), ["0100000000010000"])
        self.assertEqual(self._ids(genre="Adventure,Racing", genre_mode="all"), [])

    def test_filters(self):
        self.assertEqual(self._ids(players="4"), ["0100000000020000"])
        self.assertEqual(sorted(self._ids(rating="10")), ["0100000000010000", "0100000000020000"])
        self.assertEqual(self._ids(year_from="2023"), ["0100000000030000"])
        self.assertEqual(self._ids(year_to="2019"), ["0100000000010000"])
        self.assertEqual(self._ids(publisher="speedy"), ["0100000000020000"])
        self.assertEqual(sorted(self._ids(max_size_gb="3")), ["0100000000020000", "0100000000110000"])
        self.assertEqual(self._ids(q="blaster"), ["0100000000030000"])
        self.assertEqual(self._ids(q="alpha quest"), ["0100000000010000"])
        self.assertEqual(len(self._ids(english="1", region="all")), 5)

    def test_rating_cap(self):
        ids = self._ids(cap=10)
        self.assertNotIn("0100000000030000", ids)
        self.assertIn("0100000000110000", ids)
        self.assertNotIn("0100000000110000", self._ids(cap=10, block_unrated=True))

    def test_excluded_and_online_only_titles(self):
        self.assertNotIn("0100000000010000", self._ids(exclude_ids={"0100000000010000"}))
        with patch.dict(catalog.LIVE_SERVICE_TITLES, {"0100000000020000": "Beta Racers"}):
            self.assertNotIn("0100000000020000", self._ids())
            self.assertIn("0100000000020000", self._ids(hide_online="0"))

    def test_sorts(self):
        self.assertEqual(self._ids(sort="name_asc")[0], "0100000000010000")
        self.assertEqual(self._ids(sort="name_desc")[0], "0100000000030000")
        self.assertEqual(self._ids(sort="release_desc")[:2], ["0100000000030000", "0100000000020000"])
        self.assertEqual(self._ids(sort="release_desc")[-1], "0100000000110000")
        self.assertEqual(self._ids(sort="release_asc")[0], "0100000000010000")
        self.assertEqual(self._ids(sort="size_desc")[0], "0100000000030000")
        self.assertEqual(self._ids(sort="size_asc")[0], "0100000000110000")
        self.assertEqual(self._ids(sort="publisher")[0], "0100000000010000")

    def test_shuffle_is_stable_per_seed_and_pages_cover_everything(self):
        first = self._ids(sort="shuffle", seed="42")
        self.assertEqual(first, self._ids(sort="shuffle", seed="42"))
        self.assertCountEqual(first, self._ids(sort="name_asc"))
        paged = []
        for page in (1, 2):
            items, total = self._query(sort="shuffle", seed="42", page=str(page), page_size=2)
            paged.extend(item["title_id"] for item in items)
        self.assertEqual(paged, first[:4])
        self.assertEqual(total, len(first))

    def test_paging_total_and_row_shape(self):
        items, total = self._query(page_size=2, page="2")
        self.assertEqual(total, 4)
        self.assertEqual(len(items), 2)
        item = self._query(q="0100000000010000")[0][0]
        self.assertEqual(item["release_date"], "2019-03-01")
        self.assertEqual(item["year"], 2019)
        self.assertEqual(item["genres"], ["Adventure", "RPG"])
        self.assertEqual(item["languages"], ["en"])

    def test_genre_counts_ignore_genre_selection(self):
        filters = catalog.parse_filters(MultiDict({"genre": "RPG"}))
        counts = {row["genre"]: row["count"] for row in catalog.genre_counts(self.index, filters)}
        self.assertEqual(counts["Racing"], 1)
        self.assertEqual(counts["Other"], 1)
        self.assertNotIn("Video", counts)

    def test_rebuilds_only_when_source_changes(self):
        with patch.object(catalog, "_build", wraps=catalog._build) as build:
            catalog.ensure_catalog(self.index, self.source)
            build.assert_not_called()

    def test_parse_filters_defaults(self):
        filters = catalog.parse_filters(MultiDict())
        self.assertEqual(filters["region"], "us")
        self.assertTrue(filters["hide_owned"])
        self.assertTrue(filters["hide_apps"])
        self.assertTrue(filters["hide_online"])
        self.assertFalse(filters["hide_requested"])
        self.assertEqual(filters["sort"], "name_asc")
        self.assertEqual(catalog.parse_filters(MultiDict({"sort": "bogus", "region": "xx", "genre": "Nope"}))["genres"], [])


if __name__ == "__main__":
    unittest.main()
