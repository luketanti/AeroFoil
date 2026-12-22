"""Public services passed to add-ons. Return plain data, never ORM objects."""
from collections import defaultdict
from contextlib import nullcontext
from copy import deepcopy
from datetime import timedelta
from pathlib import Path

from flask import current_app, has_app_context

from app import addon_storage, titles
from app.constants import APP_TYPE_DLC
from app.db import Apps, Files, Titles, app_files, db


def _title(row, *, details=False):
    metadata = titles.get_game_info(row.title_id) or {}
    return {
        "title_id": row.title_id,
        "name": metadata.get("name") or row.title_id,
        **({"metadata": deepcopy(metadata)} if details else {}),
        "have_base": row.have_base,
        "up_to_date": row.up_to_date,
        "complete": row.complete,
    }


class Library:
    def __init__(self, name=None, *, app=None):
        self.name = name
        self._app = app

    def _context(self):
        if self._app is not None and not has_app_context():
            return self._app.app_context()
        return nullcontext()

    def get_libraries(self):
        from app.db import get_libraries
        with self._context():
            return [{"id": library.id, "path": library.path} for library in get_libraries()]

    def publish_file(self, source, library_path, filename, *, cancelled=None):
        return addon_storage.publish_file(self.name, source, library_path, filename, cancelled)

    def claim_archive(self, transfer_id, library_id, directory):
        """Claim a completed archive during the owning admin's add-on request."""
        from app.library_uploads import claim_archive
        return claim_archive(self.name, transfer_id, library_id, directory)

    def import_file(self, source, library_id, *, filename=None, organize=True, scan=True, cancelled=None):
        """Publish from this package's staging area and process the completed file."""
        from app.library_uploads import import_file
        with self._context():
            return import_file(self.name, source, library_id, filename=filename, organize=organize,
                               scan=scan, cancelled=cancelled)

    def get_titles(self):
        with titles.titledb_session():
            return [_title(row) for row in Titles.query.order_by(Titles.title_id)]

    def get_title(self, title_id):
        row = Titles.query.filter_by(title_id=title_id.upper()).first()
        if row is None:
            return None
        with titles.titledb_session():
            return _title(row, details=True)

    def run_maintenance(self):
        current_app.extensions["addon_maintenance"]()

    def get_installed_versions(self, title_id):
        rows = (Apps.query.join(Titles).filter(Titles.title_id == title_id.upper(), Apps.owned.is_(True))
                .order_by(Apps.app_id, Apps.app_version_num))
        return [{"app_id": row.app_id, "app_type": row.app_type, "version": int(row.app_version or 0)}
                for row in rows]

    def get_files(self, title_id):
        rows = (Files.query.join(app_files).join(Apps).join(Titles)
                .filter(Titles.title_id == title_id.upper()).distinct().order_by(Files.id))
        return [{"id": row.id, "library_id": row.library_id, "filepath": row.filepath,
                 "filename": row.filename, "size": row.size, "compressed": row.compressed}
                for row in rows]

    def get_missing_updates(self):
        from app.downloads.manager import _get_missing_updates
        return [{key: item[key] for key in ("title_id", "title_name", "version")}
                for item in _get_missing_updates()]

    def get_missing_dlc(self):
        missing = []
        by_title = defaultdict(list)
        rows = (db.session.query(Apps.title_id, Apps.app_id, Apps.app_version, Apps.owned, Apps.ignored)
                .join(Titles).filter(Titles.have_base.is_(True), Apps.app_type == APP_TYPE_DLC))
        for row in rows:
            by_title[row.title_id].append(row)
        with titles.titledb_session():
            for title in Titles.query.filter_by(have_base=True).order_by(Titles.title_id):
                for item in dlc_status(title.title_id, by_title[title.id]):
                    if not item["complete"]:
                        missing.append({
                            "title_id": title.title_id, "app_id": item["app_id"], "name": item["name"],
                            "version": item["required_version"], "owned_version": item["owned_version"],
                        })
        return missing


def dlc_status(title_id, rows):
    by_id = defaultdict(list)
    for row in rows:
        app_id = (row.app_id or "").strip().upper()
        if app_id:
            by_id[app_id].append(row)
    if not by_id:
        for app_id in titles.get_all_existing_dlc(title_id) or []:
            if app_id and app_id.strip():
                by_id[app_id.strip().upper()] = []

    for app_id, versions in sorted(by_id.items()):
        versions.sort(key=lambda row: int(row.app_version or 0), reverse=True)
        owned = next((int(row.app_version or 0) for row in versions if row.owned), None)
        if versions:
            latest = int(versions[0].app_version or 0)
            required = next((row for row in versions if not row.ignored), None)
            complete = required is None or bool(required.owned)
            required_version = int(required.app_version or 0) if required else None
        else:
            known = titles.get_all_app_existing_versions(app_id) or []
            try:
                latest = max((int(value) for value in known), default=None)
            except (TypeError, ValueError):
                latest = 0
            required_version = latest
            complete = False
        yield {
            "app_id": app_id, "name": (titles.get_game_info(app_id) or {}).get("name") or app_id,
            "latest_version": latest, "owned_version": owned, "owned": owned is not None,
            "ignored": bool(versions and versions[0].ignored and complete),
            "complete": complete, "required_version": required_version,
        }


class Locations:
    def __init__(self, fields, settings, scheduler, name=None):
        self.name = name
        self.paths = {key: (field["role"], settings.get(key, ""))
                      for key, field in fields.items() if field["type"] == "path"}
        self.scheduler = scheduler

    def get_staging_dir(self):
        return addon_storage.staging_dir(self.name)

    def temporary_directory(self):
        return addon_storage.temporary_directory(self.name)

    def library_paths(self):
        return addon_storage.library_paths()

    def seven_zip(self):
        return addon_storage.seven_zip()

    def get(self, key, role=None):
        kind, path = self.paths[key]
        if role and kind != role:
            raise ValueError("Incorrect location role")
        if kind == "library_destination" and path and Path(path) not in self.library_paths():
            return None
        return Path(path) if path else None

    def watch(self, key, callback, *, minutes=5):
        folder = self.get(key, "watch")
        if folder is None:
            return
        if not callable(callback):
            raise ValueError("Expected a callable")
        previous = None

        def poll():
            nonlocal previous
            snapshot = {p.name: (p.stat().st_size, p.stat().st_mtime_ns)
                        for p in folder.iterdir() if p.is_file() and not p.is_symlink()}
            if snapshot != previous:
                callback(folder)
                previous = snapshot

        self.scheduler.every(callback=poll, minutes=minutes)


class Downloads:
    def __init__(self, locations=None):
        self.locations = locations

    def queue(self, download_url, *, protocol=None, expected_name=None, title_id=None,
              expected_version=None, update_only=False, dlc_only=False, destination=None):
        from app.downloads.manager import queue_download_url
        path = self.locations.get(destination, "download") if destination else None
        if destination and not path:
            return False, "No download destination configured."
        return queue_download_url(download_url, protocol=protocol, expected_name=expected_name,
                                  download_path=str(path) if path else None,
                                  title_id=title_id, expected_version=expected_version,
                                  update_only=update_only, dlc_only=dlc_only)

    def get_queue(self):
        from app.downloads.manager import get_downloads_state
        return deepcopy(get_downloads_state())


class RecurringJobs:
    def __init__(self):
        self.jobs = []
        self.scheduled = []

    def every(self, *, callback, hours=0, minutes=0):
        interval = timedelta(hours=hours, minutes=minutes)
        if not callable(callback) or not timedelta(minutes=1) <= interval <= timedelta(days=365):
            raise ValueError("Provide a callback and an interval between one minute and one year")
        self.jobs.append((interval, callback))

    def start(self, scheduler, name):
        for index, (interval, callback) in enumerate(self.jobs):
            job_id = f"addon:{name}:{index}"
            scheduler.add_job(job_id=job_id, func=self._guard(callback), interval=interval)
            self.scheduled.append((scheduler, job_id))

    def _guard(self, callback):
        def run():
            if self.scheduled:
                callback()
        return run

    def stop(self):
        running, self.scheduled = self.scheduled, []
        for scheduler, job_id in running:
            scheduler.remove_job(job_id)
