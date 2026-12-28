from contextlib import nullcontext
import hashlib
from io import BytesIO
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from flask import Flask
from PIL import Image

from app import addon_storage, library, library_archives, local_file_metadata, nup, settings, titles
from app.db import Apps, Files, Libraries, Titles, db, get_shop_files
from app.downloads import manager


BASE = 0x0400000000010000


def tlv(tag, value):
    return struct.pack('<HHI', tag, 0, len(value)) + value


def fixture(packages=((BASE, 0, 0, 0),), meta=b'', codec=0, name=b'data', padding=b''):
    # One shared root with an example file. Keep game data outside the TOC.
    count = len(packages)
    pool = 48 + count * 64 + 24 + 80 + 4
    blob = (128 + pool + len(name) + len(padding) + 15) & ~15
    raw = b'x' * 64
    payload = raw
    if codec == 1:
        import zstandard
        payload = zstandard.ZstdCompressor().compress(raw)
    toc = struct.pack('<4sIQQQQQ', b'TOC\x01', count, 1, 1, pool, len(name), 0)
    for index, (tid, version, kind, flags) in enumerate(packages):
        block = meta if index == 0 else b''
        toc += struct.pack('<QIIIIBB6xQI20x', tid, 0, 0xffffffff, 0xffffffff, version,
                           kind, flags, blob + len(payload) if block else 0, len(block))
    toc += struct.pack('<IIIIQ', 0, 0, 0, 1, 0)
    toc += struct.pack('<IIQQQ32sB15x', 0, len(name), len(raw), blob, len(payload),
                       hashlib.sha256(raw).digest(), codec)
    toc += struct.pack('<I', 1) + name + padding
    header = struct.pack('<4sHHQQ32sQQII48x', b'NUP\x01', 128, 1, 128, len(toc),
                         hashlib.sha256(toc).digest(), blob, blob + len(payload) + len(meta),
                         count, 0)
    return (header + toc).ljust(blob, b'\0') + payload + meta


def standalone_program(tid=BASE, main=b'main', has_data=True):
    names = [main, b'main.npdm', b'rtld', b'sdk', b'example.bin']
    pool = b'exefsromfs' + b''.join(names)
    pool_start = 48 + 64 + 3 * 24 + 5 * 80 + 7 * 4
    blob = (128 + pool_start + len(pool) + 15) & ~15
    toc = struct.pack('<4sIQQQQQ', b'TOC\x01', 1, 3, 5, pool_start, len(pool), 0)
    toc += struct.pack('<QIIIIBB38x', tid, 0, 1, 2, 262144, 1, 1)
    for directory in [(0, 0, 0, 2), (0, 5, 2, 4), (5, 5, 6, 1)]:
        toc += struct.pack('<IIII8x', *directory)
    offset = 10
    for name in names:
        size = 0 if name == b'example.bin' and not has_data else 1
        toc += struct.pack('<IIQQQ32s16x', offset, len(name), size, blob if size else 0,
                           size, hashlib.sha256(b'x' * size).digest())
        offset += len(name)
    toc += struct.pack('<7I', *range(1, 8)) + pool
    header = struct.pack('<4sHHQQ32sQQII48x', b'NUP\x01', 128, 1, 128, len(toc),
                         hashlib.sha256(toc).digest(), blob, blob + 1, 1, 0)
    return (header + toc).ljust(blob, b'\0') + b'x'


class NupTests(unittest.TestCase):
    def setUp(self):
        Path('.tmp').mkdir(exist_ok=True)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir='.tmp'))).resolve()
        self.path = self.root / 'Example Title.NUP'

    def init_library(self):
        self.enterContext(patch.object(library, 'load_settings', return_value={}))
        app = Flask(__name__)
        app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
        db.init_app(app)
        self.enterContext(app.app_context())
        db.create_all()
        self.addCleanup(db.drop_all)
        self.addCleanup(db.session.remove)
        db.session.add(Libraries(path=str(self.root)))
        db.session.commit()
        return app

    def test_organize_keeps_whole_packs_together_across_scans(self):
        self.init_library()
        folder = self.root / f'Example Title [{BASE:016X}]'
        old = folder / 'Updates' / 'v262144' / 'Example [UPDATE][v262144].nup'
        old.parent.mkdir(parents=True)
        old.write_bytes(fixture([(BASE, 262144, 1, 1)]))
        self.path.write_bytes(fixture([(BASE, 0, 0, 0), (BASE, 65536, 1, 0),
                                       (BASE + 0x1001, 0, 2, 0)]))
        expected = {old.read_bytes(), self.path.read_bytes()}
        paths = [str(old), str(self.path)]
        library.add_files_to_library(str(self.root), paths)
        with patch.object(titles, 'keys_loaded', return_value=False):
            library.identify_library_files(str(self.root))
        self.enterContext(patch.object(titles, 'titledb_session', side_effect=lambda: nullcontext(True)))
        self.enterContext(patch.object(titles, 'get_game_info', return_value={'name': 'Example Title'}))
        self.enterContext(patch.object(titles, 'get_app_id_version_from_versions_txt', return_value=None))
        self.enterContext(patch.object(library, '_get_active_template', return_value={}))
        self.assertEqual(library.organize_files(paths)['moved'], 2)
        packs = list((folder / 'NUP').glob('*.nup'))
        self.assertEqual({p.read_bytes() for p in packs}, expected)
        self.assertEqual({p.name for p in packs}, {
            f'Example Title [{BASE:016X}] [NUP].nup',
            f'Example Title [{BASE:016X}] [NUP] (1).nup',
        })
        self.assertEqual(library.organize_library()['moved'], 0)
        self.assertEqual({f.filepath for f in Files.query.all()}, {str(p) for p in packs})
        self.assertEqual(sorted(len(f.apps) for f in Files.query.all()), [1, 3])

    def test_standalone_pack_survives_orphan_cleanup(self):
        self.init_library()
        self.path.write_bytes(fixture([(BASE, 262144, 1, 1)]))
        library.add_files_to_library(str(self.root), [str(self.path)])
        with patch.object(titles, 'keys_loaded', return_value=False):
            library.identify_library_files(str(self.root))
        update = Apps.query.one()
        update.files.append(Files(library_id=Libraries.query.one().id, filename='Update.nsp',
                                  filepath=str(self.root / 'Update.nsp')))
        db.session.commit()
        result = library.delete_orphaned_addons(dry_run=True)
        self.assertEqual(result['deleted'], 1)
        self.assertIn('Update.nsp', str(result['details']))

    def test_custom_and_legacy_flat_pack_templates(self):
        flat = {key: {'folder': '.'} for key in ('base', 'update', 'dlc', 'other')}
        pack = {'folder': 'Packs/{title_id}', 'filename': '{title}.{ext}'}
        raw = {'templates': {'flat': flat, 'custom': {'nup': pack}}}
        for normalize in (settings._normalize_library_naming_templates, library._normalize_naming_templates):
            templates = normalize(raw)['templates']
            self.assertEqual(templates['flat']['nup']['folder'], '.')
            self.assertEqual(templates['custom']['nup'], pack)

    def test_mixed_download_preserves_packs_in_move_copy_and_hardlink_modes(self):
        for mode in ('move', 'copy', 'hardlink'):
            with self.subTest(mode=mode):
                source = self.root / mode / 'incoming'
                target = self.root / mode / 'library'
                source.mkdir(parents=True)
                target.mkdir()
                update = source / 'Example [UPDATE][v65536].nsp'
                update.write_bytes(b'update')
                pack = source / 'Example.nup.hdf'
                data = fixture()
                pack.write_bytes(data)
                (target / 'Example.nup').write_bytes(b'existing')
                info = {'title_id': f'{BASE:016X}', 'title_name': 'Example Title', 'version': 65536}
                with patch.object(manager, 'get_libraries_path', return_value=[str(target)]), \
                     patch.object(manager, '_get_highest_owned_update_version', return_value=0), \
                     patch.object(manager, '_get_local_known_update_version', return_value=0), \
                     patch.object(manager, '_record_local_content_index'):
                    moved, reason = manager._move_completed_in_titledb_session(
                        {'path': str(source)}, info, copy_files=mode != 'move', hardlink_files=mode == 'hardlink')
                self.assertIsNone(reason)
                self.assertEqual(len(moved), 2)
                self.assertEqual(Path(moved[0]).read_bytes(), b'update')
                self.assertEqual(Path(moved[1]), target / 'Example (1).nup')
                self.assertEqual(Path(moved[1]).read_bytes(), data)
                self.assertEqual((target / 'Example.nup').read_bytes(), b'existing')
                self.assertEqual(source.exists(), mode != 'move')
                if mode != 'move':
                    self.assertEqual(pack.read_bytes(), data)
                    self.assertEqual(update.read_bytes(), b'update')

    def test_cleanup_keeps_unimported_pack(self):
        source = self.root / 'incoming'
        source.mkdir()
        pack = source / 'Example.nup'
        pack.write_bytes(fixture())
        manager._cleanup_download_path(str(source), str(self.root / 'library'))
        self.assertEqual(pack.read_bytes(), fixture())

    def test_pack_import_failure_does_not_clean_up_mixed_download(self):
        source = self.root / 'incoming'
        source.mkdir()
        update = source / 'Example [v65536].nsp'
        update.write_bytes(b'update')
        pack = source / 'Example.nup'
        pack.write_bytes(fixture())
        with patch.object(manager, 'get_libraries_path', return_value=[str(self.root / 'library')]), \
             patch.object(manager, '_get_highest_owned_update_version', return_value=0), \
             patch.object(manager, '_get_local_known_update_version', return_value=0), \
             patch.object(manager.shutil, 'move', side_effect=OSError('fixture transfer failure')):
            moved, reason = manager._move_completed_in_titledb_session(
                {'path': str(source)}, {'title_id': f'{BASE:016X}', 'version': 65536})
        self.assertIsNone(moved)
        self.assertIn('fixture transfer failure', reason)
        self.assertTrue(pack.exists() and update.exists())

    def test_pack_ownership_does_not_block_console_imports(self):
        self.init_library()
        tid = f'{BASE:016X}'
        self.enterContext(patch.object(manager, '_DOWNLOADS_CONTENT_INDEX_FILE', str(self.root / 'index.db')))
        self.enterContext(patch.object(titles, 'keys_loaded', return_value=False))
        self.path.write_bytes(fixture([(BASE, 0, 0, 0), (BASE, 65536, 1, 0)]))
        library.add_files_to_library(str(self.root), [str(self.path)])
        library.identify_library_files(str(self.root))
        with patch.object(manager, '_record_local_content_index') as record:
            manager._record_imported_file_content(str(self.path))
            record.assert_not_called()
        # Simulate the cache left behind by an earlier NUP import.
        manager._record_local_content_index(tid, tid, 'UPDATE', 65536)
        self.assertEqual(manager._get_known_update_version(tid), 0)
        for app in Apps.query.all():
            self.assertTrue(app.owned)
            path = self.root / f'Example [{app.app_id}][v{app.app_version}].nsp'
            path.write_bytes(b'example')
            with patch.object(titles, 'identify_appId', return_value=(tid, app.app_type)):
                self.assertIsNone(manager._detect_duplicate_reason_for_path(str(path)))
                app.files.append(Files(library_id=Libraries.query.one().id, filename=path.name, filepath=str(path)))
                db.session.commit()
                self.assertIn('duplicate', manager._detect_duplicate_reason_for_path(str(path)))
        self.assertEqual(manager._get_known_update_version(tid), 65536)
        self.assertIsNone(manager._detect_duplicate_reason_for_path(str(self.root)))

    def test_custom_filename_cannot_disguise_a_pack(self):
        entry = Files(filename='Example.nup', extension='nup', filepath=str(self.path))
        app = Apps(title=Titles(title_id=f'{BASE:016X}'), app_id=f'{BASE:016X}', app_type='BASE')
        for pattern, expected in (('{title}.nsp', 'Example.nup'), ('{title}', 'Example.nup'),
                                  ('.{title}.XCZ', 'Example.nup'), ('{title}.v1.{ext}', 'Example.v1.nup')):
            with self.subTest(pattern=pattern), patch.object(titles, 'get_app_id_version_from_versions_txt'):
                _, filename = library._build_destination(str(self.root), entry, app, 'Example', None,
                                                         {'nup': {'filename': pattern}})
                self.assertEqual(filename, expected)

    def test_zero_title_id_fails_validation_before_archive_publication(self):
        data = fixture([(BASE, 0, 0, 0), (0, 65536, 1, 0)])
        with self.assertRaisesRegex(ValueError, 'title ID'):
            nup.read_packages(BytesIO(data))
        archive = self.root / 'Example.zip'
        with ZipFile(archive, 'w') as stream:
            stream.writestr('Example.nup', data)
        with self.assertRaisesRegex(library_archives.ArchiveError, 'title ID'):
            library_archives.extract(archive, '.zip', self.root, lambda message: None, lambda: False)

    def test_addon_rejects_zero_title_id_before_publication(self):
        staged = self.root / 'staging'
        staged.mkdir()
        source = staged / 'example.part'
        source.write_bytes(fixture([(0, 0, 0, 0)]))
        with patch.object(addon_storage, 'staging_dir', return_value=staged), \
             patch.object(addon_storage, 'library_paths', return_value=[self.root]), \
             self.assertRaisesRegex(ValueError, 'title ID'):
            addon_storage.publish_file('example', source, self.root, self.path.name)
        self.assertTrue(source.exists())
        self.assertFalse(self.path.exists())

    def test_versioned_pack_is_not_imported_as_a_loose_update(self):
        path = self.root / 'Example [UPDATE][v262144].nup'
        path.write_bytes(fixture())
        self.assertEqual(manager._select_completed_update_candidate(str(path)), (None, None))
        self.assertEqual(manager._iter_importable_download_files(str(path)), [str(path)])

    def test_keyless_library_scan_and_web_download(self):
        from app import app as web
        app = self.init_library()
        self.path.write_bytes(fixture([(BASE, 0, 0, 0), (BASE, 65536, 1, 0),
                                       (BASE + 0x800, 131072, 1, 0), (BASE + 0x1001, 1, 2, 0)],
                                      tlv(5, b'Example Title'), codec=1))
        root = str(self.root)
        paths = list(library._iter_library_files(root))
        self.assertEqual(paths, [str(self.path)])
        library.add_files_to_library(root, paths)
        with patch.object(titles, 'keys_loaded', return_value=False):
            library.identify_library_files(root)
        file = Files.query.one()
        self.assertTrue(file.identified, file.identification_error)
        self.assertEqual((file.extension, file.identification_type, file.nb_content), ('nup', 'nup', 4))
        self.assertTrue(file.multicontent)
        self.assertEqual(Titles.query.one().title_id, f'{BASE:016X}')
        self.assertEqual({(a.app_type, a.app_id, a.app_version) for a in file.apps}, {
            ('BASE', f'{BASE:016X}', '0'), ('UPDATE', f'{BASE + 0x800:016X}', '65536'),
            ('UPDATE', f'{BASE + 0x800:016X}', '131072'), ('DLC', f'{BASE + 0x1001:016X}', '1')})
        self.assertEqual(titles._candidate_paths_for_local_metadata_lookup(f'{BASE:016X}'), paths)
        base = Apps.query.filter_by(app_type='BASE').one()
        self.assertEqual(web._build_library_download_files(base)[0]['filename'], self.path.name)
        self.assertFalse(library.convert_single_to_nsz(file.id, '')['success'])
        other = Files(library_id=file.library_id, filename='Example.nsp', filepath=str(self.root / 'Example.nsp'))
        base.files.append(other)
        db.session.commit()
        with patch.object(titles, 'titledb_session', return_value=nullcontext(False)):
            listed = web._build_enriched_shop_files()
        self.assertEqual([item['url'] for item in listed], [f'/api/get_game/{other.id}#Example.nsp'])
        self.assertEqual([item['id'] for item in get_shop_files()], [other.id])
        self.assertEqual(library.delete_duplicates(dry_run=True)['deleted'], 0)
        self.assertIsNone(library._get_file_signature(str(self.path)))
        with app.test_request_context('/api/get_game/1', headers={'User-Agent': 'Tinfoil'}):
            self.assertEqual(web.serve_game.__wrapped__(file.id).status_code, 404)

        # A newer update in the pack cannot replace an installable copy.
        older = Apps.query.filter_by(app_type='UPDATE', app_version='65536').one()
        older.files.append(Files(library_id=file.library_id, filename='Update.nsp',
                                 filepath=str(self.root / 'Update.nsp')))
        db.session.commit()
        self.assertEqual(library.delete_older_updates(dry_run=True)['deleted'], 0)

    def test_downloads_do_not_trust_filename_or_discard_overlapping_pack(self):
        path = self.root / 'Example [0400000000010000][v0].nup'
        path.write_bytes(b'bad')
        with patch.object(titles, 'identify_file_from_filename', side_effect=AssertionError):
            self.assertEqual(manager._identify_download_contents(str(path)), [])
        path.write_bytes(fixture([(BASE, 0, 0, 0), (BASE, 1, 1, 0)]))
        with patch.object(manager, 'get_all_title_apps', return_value=[{'app_type': 'BASE', 'owned': True}]):
            self.assertIsNone(manager._detect_duplicate_reason_for_path(str(path)))

    def test_alignment_padding_inside_or_outside_hashed_toc(self):
        for padding in (b'', bytes(13)):
            data = fixture([(BASE, 262144, 1, 1)], name=b'example', padding=padding,
                           meta=tlv(5, b'Example Title'))
            self.path.write_bytes(data)
            self.assertEqual(nup.read_metadata(BytesIO(data))['name'], 'Example Title')
            _, ok, contents, error = titles.identify_file(self.path)
            self.assertTrue(ok, error)
            self.assertEqual(contents[0]['version'], 262144)
            self.assertEqual(contents[0]['type'], 'UPDATE')

    def test_rejects_nonzero_partial_and_excess_table_padding(self):
        for padding in (bytes(12) + b'x', bytes(12), bytes(29)):
            with self.subTest(length=len(padding)), self.assertRaisesRegex(ValueError, 'table padding'):
                nup.read_packages(BytesIO(fixture(name=b'example', padding=padding)))

    def test_archive_validates_nup_before_import(self):
        archive = self.root / 'Example.zip'
        for data in (fixture(), b'PFS0' + bytes(512)):
            with ZipFile(archive, 'w') as stream:
                stream.writestr('folder/Example.NUP', data)
            args = (archive, '.zip', self.root, lambda message: None, lambda: False)
            if data.startswith(b'NUP'):
                (path, name), = library_archives.extract(*args)
                self.assertEqual(name, 'Example.nup')
                self.assertEqual(path.read_bytes(), data)
                path.unlink()
            else:
                with self.assertRaises(library_archives.ArchiveError):
                    library_archives.extract(*args)

    def test_rescan_links_merged_pack_to_existing_missing_base(self):
        from app import app as web
        app = self.init_library()
        root = str(self.root)
        self.path.write_bytes(standalone_program())
        library.add_files_to_library(root, [str(self.path)])
        self.enterContext(patch.object(titles, 'keys_loaded', return_value=False))
        self.enterContext(patch.object(titles, 'titledb_session', side_effect=lambda: nullcontext(False)))
        self.enterContext(patch.object(titles, 'get_game_info', return_value={}))
        self.enterContext(patch.object(titles, 'get_all_existing_versions', return_value=[]))
        self.enterContext(patch.object(web, '_request_has_cheat_access', return_value=False))
        title = Titles(title_id=f'{BASE:016X}')
        base = Apps(title=title, app_type='BASE', app_id=title.title_id, app_version='0', owned=False)
        update = Apps(title=title, app_type='UPDATE', app_id=f'{BASE + 0x800:016X}',
                      app_version='262144', owned=True)
        file = Files.query.one()
        file.identified = True
        file.identification_type = 'nup'
        file.nb_content = 1
        file.apps.append(update)
        db.session.add_all([base, update])
        db.session.commit()
        library.identify_library_files(root)
        library.update_titles()
        with app.test_request_context(f'/api/title-details?app_id={BASE:016X}&app_type=BASE'):
            game = web.get_title_details_api.__wrapped__().get_json()['game']
        self.assertTrue(game['owned'] and game['has_base'] and game['has_latest_version'])
        self.assertEqual(game['size'], self.path.stat().st_size)
        self.assertEqual(game['version'][0]['version'], 262144)
        self.assertEqual(game['version'][0]['files'], game['files'])
        self.assertFalse(game['version'][0]['deletable'])
        self.assertEqual(Apps.query.count(), 2)
        with patch.object(titles, 'identify_file') as identify:
            library.identify_library_files(root)
            identify.assert_not_called()

    def test_patch_id_or_incomplete_tree_stays_update_only(self):
        for data in (standalone_program(BASE + 0x800), standalone_program(main=b'other'),
                     standalone_program(has_data=False)):
            self.path.write_bytes(data)
            _, ok, contents, error = titles.identify_file(self.path)
            self.assertTrue(ok, error)
            self.assertEqual([item['type'] for item in contents], ['UPDATE'])

    def test_standalone_patch_and_addon(self):
        for tid, kind, flags in [(BASE, 1, 1), (BASE + 0x1001, 2, 0)]:
            self.path.write_bytes(fixture([(tid, 3, kind, flags)]))
            with patch.object(titles, 'keys_loaded', side_effect=AssertionError), patch.object(
                    titles, 'identify_appId', return_value=(None, None)):
                _, success, contents, error = titles.identify_file(self.path)
            self.assertTrue(success, error)
            self.assertEqual(contents[0]['title_id'], f'{BASE:016X}')

    def test_multiple_content_indexes_share_one_dlc_version(self):
        addon = (BASE + 0x1001, 0, 2, 0)
        self.path.write_bytes(fixture([(BASE, 0, 0, 0), addon, addon]))
        _, ok, contents, error = titles.identify_file(self.path)
        self.assertTrue(ok, error)
        self.assertEqual([item['type'] for item in contents], ['BASE', 'DLC'])

    def test_metadata_and_localized_icon(self):
        icon = BytesIO()
        Image.new('RGB', (8, 8)).save(icon, format='PNG')

        def localized(value):
            return b'\x05en-us' + struct.pack('<I', len(value)) + value

        for shift in (0, 1):
            values = [(4, b'1.2'), (5, b'Example'), (6, b'Example Publisher'),
                      (8, b'Example Source'), (9, localized(b'Example Title')),
                      (10, localized(icon.getvalue()))]
            self.path.write_bytes(fixture(meta=b''.join(tlv(tag - shift, v) for tag, v in values)))
            info = local_file_metadata.extract_local_metadata(self.path, preferred_language='en',
                                                              preferred_region='US')
            self.assertEqual(info['name'], 'Example Title')
            self.assertEqual(info['publisher'], 'Example Publisher')
            self.assertEqual(info['display_version'], '1.2')
            self.assertTrue(info['icon_bytes'].startswith(b'\xff\xd8'))
            fallback = local_file_metadata.extract_local_metadata(self.path, preferred_language='fr')
            self.assertEqual(fallback['name'], 'Example')

    def test_rejects_malformed_indexes_without_filename_fallback(self):
        path = self.root / 'Example [0400000000010000][v0].nup'
        damaged = bytearray(fixture())
        damaged[128] ^= 1
        for data in [b'', fixture()[:-1], damaged, fixture(codec=3), fixture([(BASE, 1, 1, 0)]),
                     fixture([(BASE, 0, 5, 0)]), fixture([(BASE, 0, 0, 0)] * 2)]:
            path.write_bytes(data)
            method, ok, contents, error = titles.identify_file(path)
            self.assertEqual((method, ok, contents), ('nup', False, []))
            self.assertTrue(error)

    def test_bounds_checked_even_with_matching_checksum(self):
        for offset, value in [(32, 99), (48 + 8, 2), (48 + 32, 1), (112 + 8, 3),
                              (136 + 16, 16), (136 + 24, 9999), (216, 2)]:
            with self.subTest(offset=offset):
                data = bytearray(fixture(meta=tlv(5, b'Example')))
                struct.pack_into('<I', data, 128 + offset, value)
                data[24:56] = hashlib.sha256(data[128:128 + 224]).digest()
                with self.assertRaises(ValueError):
                    nup.read_packages(BytesIO(data))

    def test_bad_optional_metadata_does_not_hide_package(self):
        self.path.write_bytes(fixture(meta=tlv(5, b'Example')[:-1]))
        self.assertEqual(local_file_metadata.extract_local_metadata(self.path), {})
        self.assertTrue(titles.identify_file(self.path)[1])
