"""Admin-managed ZIP packages. Installation never imports uploaded code."""
import hmac
import logging
import ntpath
from pathlib import Path
import secrets
import shutil
import stat
import tempfile
import threading
import zipfile
import zlib

from flask import Blueprint, current_app, jsonify, request, session

from app.addons import IDENTIFIER, InvalidVersion, addons, read_manifest, version_key
from app.addon_settings import Preferences
from app.addon_ui import contributions
from app.auth import access_required
from app.constants import CONFIG_DIR
from app.downloads.client import get_supported_download_clients

logger = logging.getLogger(__name__)
routes = Blueprint("addon_admin", __name__, url_prefix="/api/addons")
MAX_ZIP = 10 * 1024 * 1024
MAX_EXPANDED = 32 * 1024 * 1024


class AddonError(Exception):
    pass


def _reserved(part):
    if hasattr(ntpath, "isreserved"):
        return ntpath.isreserved(part)
    from pathlib import PureWindowsPath
    return PureWindowsPath(part).is_reserved()


def extract_package(stream, destination):
    stream.seek(0, 2)
    if stream.tell() > MAX_ZIP:
        raise AddonError("ZIP files must be at most 10 MiB.")
    stream.seek(0)
    with zipfile.ZipFile(stream) as archive:
        entries = archive.infolist()
        if len(entries) > 512 or sum(item.file_size for item in entries) > MAX_EXPANDED:
            raise AddonError("The ZIP exceeds 512 entries or 32 MiB unpacked.")
        files = []
        for item in entries:
            path = item.orig_filename
            parts = path.removesuffix("/").split("/")
            kind = stat.S_IFMT(item.external_attr >> 16)
            if (kind not in (0, stat.S_IFREG, stat.S_IFDIR)
                    or item.flag_bits & 1 or item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    or len(parts) > 20 or len(path) > 512
                    or any(not part or part.endswith((" ", ".")) or ":" in part or "\\" in part
                           or "\x00" in part or _reserved(part) for part in parts)):
                raise AddonError("Unsafe path, link, encrypted file or unsupported ZIP format.")
            if not item.is_dir() and parts[0] != "__MACOSX" and parts[-1] != ".DS_Store":
                files.append((item, parts))

        manifests = [parts[:-1] for _, parts in files if parts[-1] == "addon.json"]
        if len(manifests) != 1 or len(manifests[0]) > 1:
            raise AddonError("Include one addon.json at the ZIP root or in a single folder.")
        prefix = manifests[0]
        seen = set()
        for item, parts in files:
            if parts[:len(prefix)] != prefix or len(parts) <= len(prefix):
                raise AddonError("All files must belong to one package.")
            relative = Path(*parts[len(prefix):])
            if "__pycache__" in relative.parts or relative.suffix.lower() in (".pyc", ".pyo"):
                continue
            key = relative.as_posix().casefold()
            if key in seen or (key == "addon.json" and item.file_size > 65536):
                raise AddonError("Duplicate file or oversized manifest.")
            seen.add(key)
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(item) as source, target.open("xb") as output:
                shutil.copyfileobj(source, output)
    if not (destination / "__init__.py").is_file():
        raise AddonError("Missing __init__.py.")
    name = read_manifest(destination)
    if _reserved(name):
        raise AddonError("Reserved add-on ID.")
    return name


class InstalledAddons:
    def __init__(self, root, registry):
        self.root = Path(root)
        self.registry = registry
        self.external = set()
        self.lock = threading.RLock()

    def folders(self):
        if not self.root.is_dir():
            return []
        return sorted(folder for folder in self.root.iterdir()
                      if IDENTIFIER.fullmatch(folder.name) and folder.is_dir() and not folder.is_symlink())

    def restore(self):
        self.external = set(self.registry.status)
        for folder in self.folders():
            if folder.name in self.external:
                continue
            try:
                self._restore_previous(folder)
                if (folder / "enabled").is_file():
                    self.activate(folder.name)
            except (Exception, SystemExit):
                self.registry.status[folder.name] = "Failed to load"
                logger.exception("Could not restore add-on %s", folder.name)

    def release(self, name):
        package, _ = self.locations(name)
        try:
            return read_manifest(package, details=True).get("version")
        except (OSError, ValueError, RecursionError):
            # A damaged installation can still be repaired by replacing its ZIP.
            return None

    def inventory(self):
        result = [{"id": name, "status": self.registry.status[name], "external": True}
                  for name in sorted(self.external)]
        for folder in self.folders():
            if folder.name not in self.external:
                result.append({"id": folder.name, "status": self.registry.status.get(folder.name, "Disabled"),
                               "external": False})
        for item in result:
            registration = self.registry.registrations.get(item["id"])
            item["tab"] = registration.ui.settings_tab if registration else None
            if not item["external"]:
                item["admin_only"] = (self.root / item["id"] / "admin-only").exists()
            item["version"] = None
            try:
                item["version"] = self.release(item["id"])
                item["fields"] = self.preferences(item["id"]).public_fields()
            except (OSError, ValueError, RecursionError, AddonError):
                item["fields"] = []
        return result

    def locations(self, name):
        if not IDENTIFIER.fullmatch(name):
            raise AddonError("Invalid add-on ID.")
        if name in self.external:
            if name not in self.registry.external_packages:
                raise AddonError("Server package unavailable.")
            return self.registry.external_packages[name]
        folder = self.root / name
        if not folder.is_dir() or folder.is_symlink():
            raise AddonError("Add-on not found.")
        return folder / "package", folder / "settings.json"

    def preferences(self, name):
        return Preferences(*self.locations(name))

    def activate(self, name, values=None):
        package, path = self.locations(name)
        if values is None:
            values = Preferences(package, path).values
        restricted = name not in self.external and (self.root / name / "admin-only").exists()
        storage = None if name in self.external else path.with_name("storage.sqlite3")
        self.registry.activate(name, package, values, admin_only=restricted, storage_path=storage)

    def save_settings(self, name, changes):
        package, path = self.locations(name)
        try:
            preferences = Preferences(package, path)
            values = preferences.updated(changes)
        except (ValueError, RecursionError) as exc:
            raise AddonError("Invalid add-on settings. Check the field values.") from exc
        if name not in self.registry.registrations:
            preferences.write(values)
            return
        self.registry.deactivate(name)
        try:
            self.activate(name, values)
            preferences.write(values)
        except (Exception, SystemExit) as exc:
            logger.exception("Could not apply settings for %s", name)
            self.registry.deactivate(name)
            try:
                self.activate(name, preferences.values)
            except (Exception, SystemExit):
                self.registry.status[name] = "Failed to load"
                logger.exception("Could not restore add-on %s", name)
                raise AddonError("Reload failed. Reopen the manager and check the server log.") from exc
            raise AddonError("Could not apply settings. Previous settings restored.") from exc

    def _restore_previous(self, folder):
        # A previous package is present only until the replacement has committed.
        previous = folder / ".previous"
        if not previous.exists():
            return
        current = folder / "package"
        with tempfile.TemporaryDirectory(dir=self.root, prefix=".rollback-") as tmp:
            if current.exists():
                current.rename(Path(tmp) / "rejected")
            previous.rename(current)

    def _replace_package(self, name, candidate):
        if name in self.external:
            raise AddonError("Server-managed add-ons cannot be updated here.")
        current, settings = self.locations(name)
        folder = current.parent
        previous = folder / ".previous"
        if previous.exists():
            raise AddonError("An interrupted update needs recovery. Restart AeroFoil first.")
        try:
            compile((candidate / "__init__.py").read_bytes(), "__init__.py", "exec")
            incoming = Preferences(candidate, settings)
            if settings.exists():
                old = Preferences(current, settings)
                for key, field in incoming.fields.items():
                    if (field["type"] != "secret" and key in incoming.saved_keys
                            and old.fields.get(key, {}).get("type", "secret") == "secret"):
                        raise AddonError("A saved private setting cannot become a public field.")
        except (ValueError, SyntaxError, RecursionError) as exc:
            raise AddonError("The new package has invalid Python or incompatible saved settings.") from exc

        enabled = (folder / "enabled").is_file()
        was_active = name in self.registry.registrations
        current.rename(previous)
        try:
            self.registry.deactivate(name)
            candidate.rename(current)
            if enabled:
                self.activate(name, incoming.values)
            # Move the backup into the temporary upload directory only after success.
            previous.rename(candidate.parent / "retired")
        except (Exception, SystemExit) as exc:
            logger.exception("Could not update add-on %s", name)
            self.registry.deactivate(name)
            try:
                self._restore_previous(folder)
                if was_active:
                    self.activate(name)
                elif enabled:
                    self.registry.status[name] = "Failed to load"
            except (Exception, SystemExit) as recovery_error:
                self.registry.status[name] = "Failed to load"
                logger.exception("Could not restore add-on %s", name)
                raise AddonError("Recovery failed. Restart AeroFoil and check the server log.") from recovery_error
            raise AddonError("Update failed. The previous package was restored. Check the server log.") from exc

    def install(self, stream, *, update_id=None, preview=False, confirmation=None):
        self.root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=self.root, prefix=".install-") as staging:
            package = Path(staging) / "content" / "package"
            package.mkdir(parents=True)
            try:
                name = extract_package(stream, package)
            except InvalidVersion as exc:
                raise AddonError(str(exc)) from exc
            except (zipfile.BadZipFile, ValueError, RecursionError, NotImplementedError, EOFError,
                    zlib.error, FileExistsError, NotADirectoryError) as exc:
                raise AddonError("Invalid ZIP or incompatible add-on manifest.") from exc
            if update_id is not None:
                if name != update_id:
                    raise AddonError("The ZIP ID must match the add-on you selected.")
                if name in self.external:
                    raise AddonError("Server-managed add-ons cannot be updated here.")
                current = self.release(name)
                incoming = read_manifest(package, details=True).get("version")
                change = "update"
                if current and incoming:
                    old, new = version_key(current), version_key(incoming)
                    change = "upgrade" if new > old else "downgrade" if new < old else "reinstall"
                elif current:
                    change = "remove_version"
                enabled = (self.root / name / "enabled").is_file()
                comparison = dict(current=current, incoming=incoming, change=change, enabled=enabled)
                if preview:
                    return comparison
                if confirmation is not None and confirmation != comparison:
                    raise AddonError("The add-on changed. Review the ZIP again.")
                if change in ("downgrade", "remove_version") and confirmation is None:
                    raise AddonError("Confirm the version change before replacing this add-on.")
                self._replace_package(name, package)
                return name
            folder = self.root / name
            if name in self.external or folder.exists() or folder.is_symlink():
                raise AddonError("Already installed. Use Update ZIP beside the installed add-on.")
            package.parent.rename(folder)
        return name

    def change(self, name, action):
        if not IDENTIFIER.fullmatch(name) or name in self.external:
            raise AddonError("Invalid or server-managed add-on.")
        folder = self.root / name
        marker = folder / "enabled"
        if not folder.is_dir() or folder.is_symlink():
            raise AddonError("Add-on not found.")
        if action in ("restrict", "unrestrict"):
            policy = folder / "admin-only"
            if action == "restrict":
                policy.touch()
            else:
                policy.unlink(missing_ok=True)
            if name in self.registry.registrations:
                self.registry.registrations[name].ui.admin_only = policy.exists()
        elif action == "enable":
            if name in self.registry.registrations:
                raise AddonError("Already enabled.")
            try:
                self.activate(name)
                marker.touch()
            except (Exception, SystemExit) as exc:
                self.registry.deactivate(name)
                marker.unlink(missing_ok=True)
                logger.exception("Could not enable add-on %s", name)
                raise AddonError("Activation failed. Check the server log for details.") from exc
        elif action == "disable":
            marker.unlink(missing_ok=True)
            self.registry.deactivate(name)
        elif action == "uninstall":
            if marker.exists() or name in self.registry.registrations:
                raise AddonError("Disable the add-on before uninstalling it.")
            shutil.rmtree(folder)
            self.registry.deactivate(name)
        else:
            raise AddonError("Unknown action.")


installed = InstalledAddons(Path(CONFIG_DIR) / "installed_addons", addons)


@routes.get("")
@access_required("admin")
def list_addons():
    token = session.setdefault("addon_token", secrets.token_hex(32))
    with installed.lock:
        response = jsonify(addons=installed.inventory(), token=token)
    response.headers["Cache-Control"] = "no-store"
    return response


@routes.post("/install")
@routes.post("/<name>/<action>")
@access_required("admin")
def manage_addons(name=None, action=None):
    token = session.get("addon_token")
    if not token or not hmac.compare_digest(token.encode(), request.headers.get("X-Addon-Token", "").encode()):
        return jsonify(error="Reopen the add-on manager and try again."), 403
    try:
        with installed.lock:
            if name is None or action in ("update", "preview"):
                request.max_content_length = MAX_ZIP + 65536
                upload = request.files.get("file")
                if not upload or not upload.filename.lower().endswith(".zip"):
                    raise AddonError("Choose a ZIP file.")
                if action == "preview":
                    return jsonify(installed.install(upload.stream, update_id=name, preview=True))
                confirmation = None
                if name and "confirmation" in request.form:
                    try:
                        confirmation = current_app.json.loads(request.form["confirmation"])
                    except (ValueError, RecursionError) as exc:
                        raise AddonError("Invalid version confirmation.") from exc
                    if not isinstance(confirmation, dict):
                        raise AddonError("Invalid version confirmation.")
                name = installed.install(upload.stream, update_id=name, confirmation=confirmation)
            elif action == "settings":
                request.max_content_length = 1024 * 1024
                installed.save_settings(name, request.get_json(silent=True))
            else:
                installed.change(name, action)
            nav = contributions()["addon_nav"] if "addon_ui" in current_app.blueprints else []
            return jsonify(addons=installed.inventory(), id=name, clients=get_supported_download_clients(), nav=nav)
    except AddonError as exc:
        return jsonify(error=str(exc)), 400
    except OSError:
        logger.exception("Add-on storage error")
        return jsonify(error="Cannot write add-on files. Check storage and permissions."), 500
