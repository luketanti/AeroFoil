import io
import tempfile
import threading
import unittest
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

from PIL import Image

from app import app as routes
from app import media_cache, sphaira, titles


TITLE = '0100000000001000'
URL = '//example.invalid/art.png?revision=1'


class MediaCacheTests(unittest.TestCase):
    def setUp(self):
        Path('.tmp').mkdir(exist_ok=True)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir='.tmp'))).resolve()
        for module in (routes, titles):
            self.enterContext(patch.object(module, 'CACHE_DIR', str(self.root)))
        self.enterContext(patch.object(routes, '_media_cache_index', {'icon': {}, 'banner': {}}))
        self.enterContext(patch.object(routes, '_is_cyberfoil_request', return_value=False))
        self.enterContext(patch.object(routes, '_get_media_prefetch_ids', return_value=[TITLE]))
        self.enterContext(patch.object(titles, 'load_titledb'))
        self.enterContext(patch.object(titles, 'release_titledb'))
        self.info = self.enterContext(patch.object(titles, 'get_game_info', return_value={
            'iconUrl': URL, 'bannerUrl': URL,
        }))
        self.get = self.enterContext(patch.object(routes.requests, 'get'))
        data = io.BytesIO()
        Image.new('RGB', (40, 30), 'blue').save(data, format='PNG')
        self.image = data.getvalue()

    def browse(self, kind='icon', query=''):
        view = routes.shop_icon_api if kind == 'icon' else routes.shop_banner_api
        with routes.app.test_request_context('/api/shop/' + kind + '/' + TITLE + query):
            with view.__wrapped__(TITLE) as response:
                response.direct_passthrough = False
                return response.get_data(), response.headers['Cache-Control']

    def prefetch(self, kind):
        view = routes.prefetch_media_icons_api if kind == 'icon' else routes.prefetch_media_banners_api
        with routes.app.test_request_context('/', method='POST'):
            return view.__wrapped__().get_json()

    def concurrent_requests(self, first, second, response):
        # Hold the first network call until a second request waits for its result.
        started = threading.Event()
        waiting = threading.Event()

        class ObservedFuture(Future):
            def result(self, timeout=None):
                waiting.set()
                return super().result(timeout=5)

        def fetch(*args, **kwargs):
            started.set()
            if not waiting.wait(timeout=5):
                raise AssertionError('Second request did not share the pending download')
            return response

        self.get.side_effect = fetch
        with patch.object(media_cache, 'Future', ObservedFuture), ThreadPoolExecutor(max_workers=2) as pool:
            one = pool.submit(first)
            self.assertTrue(started.wait(timeout=5))
            two = pool.submit(second)
            results = one.result(timeout=10), two.result(timeout=10)
        self.get.assert_called_once()
        self.assertTrue(waiting.is_set())
        return results

    def test_prefetch_and_web_banner_share_original_and_cache_both_sizes(self):
        counts, (body, header) = self.concurrent_requests(
            lambda: self.prefetch('banner'), lambda: self.browse('banner', '?size=web'),
            Mock(status_code=200, content=self.image),
        )
        self.assertEqual(counts['fetched'], 1)
        self.assertIn('immutable', header)
        with Image.open(io.BytesIO(body)) as image:
            self.assertEqual(image.size, routes._WEB_BANNER_SIZE)
        self.assertEqual(self.prefetch('banner')['skipped'], 1)
        self.info.reset_mock()
        full, _ = self.browse('banner')
        with Image.open(io.BytesIO(full)) as image:
            self.assertEqual(image.size, routes._BANNER_SIZE)
        self.info.assert_not_called()
        self.get.assert_called_once()
        self.assertEqual(self.get.call_args.args[0], 'https:' + URL)

    def test_concurrent_icons_share_download_and_resize(self):
        with patch.object(routes, '_resize_image_to_path', wraps=routes._resize_image_to_path) as resize:
            first, second = self.concurrent_requests(self.browse, self.browse, Mock(status_code=200, content=self.image))
        self.assertEqual(first, second)
        self.assertIn('immutable', first[1])
        resize.assert_called_once()

    def test_failed_download_is_shared_and_next_request_retries(self):
        one, two = self.concurrent_requests(self.browse, self.browse, Mock(status_code=200, content=b'invalid'))
        self.assertEqual(one, two)
        self.assertIn('no-store', one[1])
        self.assertEqual(list((self.root / 'icons').iterdir()), [])
        self.get.side_effect = None
        self.get.return_value = Mock(status_code=200, content=self.image)
        self.assertIn('immutable', self.browse()[1])
        self.assertEqual(self.get.call_count, 2)

    def test_different_screenshot_sizes_share_one_source_download(self):
        response = self.get.return_value
        response.__enter__.return_value.iter_content.return_value = [self.image]

        def screenshot(size):
            return sphaira.cached_screenshot(str(self.root), TITLE, 0, 'https:' + URL, size)

        thumb, screen = self.concurrent_requests(lambda: screenshot('THUMB'), lambda: screenshot('SCREEN'), response)
        self.assertNotEqual(thumb, screen)
        for path in (thumb, screen):
            with Image.open(path) as image:
                image.verify()

    def test_failed_publication_preserves_previous_file_and_cleans_up(self):
        target = self.root / 'icons' / (TITLE + '.jpg')
        with self.assertRaises(OSError):
            with media_cache.atomic_path(target) as staging:
                Path(staging).write_bytes(b'partial')
                self.assertIsNone(routes._get_cached_media_filename(str(target.parent), TITLE))
                self.assertIsNone(titles._find_cached_media_path(TITLE, 'icons'))
                raise OSError('Interrupted write')
        self.assertEqual(list(target.parent.iterdir()), [])
        self.assertEqual(titles._cache_local_media(TITLE, self.image), (True, False))
        with patch.object(media_cache.os, 'replace', side_effect=OSError('Busy')):
            self.assertEqual(titles._cache_local_media(TITLE, b'replacement'), (False, False))
        self.assertEqual(target.read_bytes(), self.image)
        self.assertEqual(list(target.parent.iterdir()), [target])

    def test_resize_failure_serves_original_and_retries_variant(self):
        self.get.return_value = Mock(status_code=200, content=self.image)

        def fail_save(image, path, **kwargs):
            Path(path).write_bytes(b'partial')
            raise OSError('Interrupted resize')

        with patch.object(Image.Image, 'save', fail_save):
            self.assertEqual(self.browse()[0], self.image)
        variant = self.root / routes._media_variant_dirname('icon')
        self.assertEqual(list(variant.iterdir()), [])
        with Image.open(io.BytesIO(self.browse()[0])) as image:
            self.assertEqual(image.size, routes._ICON_SIZE)
        self.get.assert_called_once()

    def test_unrelated_artwork_can_download_in_parallel(self):
        barrier = threading.Barrier(2, timeout=5)

        def fetch(*args, **kwargs):
            barrier.wait()
            return Mock(status_code=200, content=self.image)

        self.get.side_effect = fetch
        with ThreadPoolExecutor(max_workers=2) as pool:
            for _, header in pool.map(self.browse, ['icon', 'banner']):
                self.assertIn('immutable', header)
        self.assertEqual(self.get.call_count, 2)
