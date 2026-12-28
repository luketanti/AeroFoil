"""UI contributions belong to one registration and never modify Flask's route map."""
import hmac
from itertools import islice
from pathlib import Path
import re
import secrets

from flask import (Blueprint, abort, current_app, jsonify, render_template, render_template_string,
                   request, send_file, session, url_for)
from flask_login import current_user

from app.addons import IDENTIFIER, addons

routes = Blueprint("addon_ui", __name__, url_prefix="/addons")


def _allowed(permission):
    if not current_user.is_authenticated:
        return False
    if permission == "user":
        return not current_user.frozen
    return bool(current_user.has_access(permission))


SLOTS = {
    "library": "shop", "requests": "shop", "profile": "user", "saves": "backup",
    "activity": "admin", "users": "admin", "manage": "admin", "upload": "admin", "cheats": "admin",
}


def _visible(entry):
    placement = entry.get("placement")
    return _allowed(entry["permission"]) and (not placement or _allowed(SLOTS[placement]))


def _file(folder, filename, extensions):
    root = folder.resolve()
    target = (root / filename).resolve()
    if (not target.is_relative_to(root) or not target.is_file()
            or target.suffix.lower() not in extensions):
        raise ValueError("Invalid add-on UI file")
    return target


class UI:
    def __init__(self, name, folder):
        self.name = name
        self.folder = folder
        self.entries = {}
        self.nav = []
        self.admin_only = False
        self.settings_tab = None

    def _add(self, kind, key, label, callback, permission):
        if not IDENTIFIER.fullmatch(key) or (kind, key) in self.entries:
            raise ValueError("Invalid or duplicate UI identifier")
        if permission not in ("admin", "user", "shop", "backup", "cheats"):
            raise ValueError("Invalid UI permission")
        if not isinstance(label, str) or not label.strip() or (kind != "page" and not callable(callback)):
            raise ValueError("Invalid UI label or callback")
        entry = dict(kind=kind, id=key, label=label, callback=callback, permission=permission)
        self.entries[kind, key] = entry
        return entry

    def add_page(self, id, template=None, *, label=None, permission="admin", scripts=(), styles=(), components=()):
        entry = self._add("page", id, label or id, None, permission)
        template_path = _file(self.folder / "templates", template, {".html"}) if template else None
        assets = {}
        for filenames, suffix in ((scripts, ".js"), (styles, ".css")):
            for filename in filenames:
                assets[filename] = _file(self.folder / "static", filename, {suffix})
        entry.update(template=template_path, scripts=list(scripts), styles=list(styles),
                     assets=assets, components=list(components))

    def add_nav_item(self, label, page, icon="bi-puzzle"):
        if not re.fullmatch(r"bi-[a-z0-9-]+", icon) or not isinstance(label, str):
            raise ValueError("Invalid navigation item")
        self.nav.append(dict(page=page, icon=icon, label=label))

    def add_settings_tab(self, label):
        if self.settings_tab or not isinstance(label, str) or not label.strip():
            raise ValueError("Expected one settings tab per package")
        self.settings_tab = label

    def add_endpoint(self, id, callback, *, permission="admin"):
        self._add("api", id, id, callback, permission)

    def add_upload_endpoint(self, id, callback):
        """Receive one bounded binary block from a signed-in administrator."""
        self._add("upload", id, id, callback, "admin")

    def add_library_action(self, label, callback, *, id="library", permission="admin"):
        self._add("library", id, label, callback, permission)

    def add_title_action(self, label, callback, *, id="title", permission="admin"):
        self._add("title", id, label, callback, permission)

    def add_title_tab(self, label, callback, *, id="details", permission="admin"):
        self._add("tab", id, label, callback, permission)

    def _place(self, placement, kind, key, label, callback, permission):
        if placement not in SLOTS:
            raise ValueError("Unknown add-on placement")
        self._add(kind, key, label, callback, permission)["placement"] = placement

    def add_widget(self, label, callback, *, id="summary", permission="admin", placement="library"):
        self._place(placement, "widget", id, label, callback, permission)

    def add_action(self, placement, label, callback, *, id="action", permission="admin"):
        self._place(placement, "action", id, label, callback, permission)

    def add_library_filter(self, label, callback, *, id="collection", permission="admin"):
        self._place("library", "filter", id, label, callback, permission)

    def add_download_action(self, label, callback, *, id="download"):
        self._add("download", id, label, callback, "admin")

    def validate(self, settings):
        if self.settings_tab and not settings:
            raise ValueError("A settings tab needs manifest fields")
        for item in self.nav:
            if ("page", item["page"]) not in self.entries:
                raise ValueError("Navigation requires a registered page")
        for entry in self.entries.values():
            for component in entry.get("components", []):
                if not isinstance(component, dict) or component.get("type") not in ("text", "metric", "button"):
                    raise ValueError("Invalid UI component")
                if component["type"] == "button":
                    endpoint = self.entries.get(("api", component.get("endpoint")))
                    if not endpoint or endpoint["permission"] != entry["permission"]:
                        raise ValueError("Page button requires a matching endpoint permission")


@routes.app_context_processor
def contributions():
    nav, controls, settings, filters = [], [], [], []
    if current_user.is_authenticated:
        for name, registration in list(addons.registrations.items()):
            ui = registration.ui
            if ui.admin_only and not _allowed('admin'):
                continue
            for item in ui.nav:
                if _allowed(ui.entries["page", item["page"]]["permission"]):
                    nav.append(dict(item, url=url_for("addon_ui.page", name=name, page_id=item["page"])))
            if ui.settings_tab and _allowed("admin"):
                settings.append(dict(name=name, label=ui.settings_tab))
            for (kind, key), entry in ui.entries.items():
                if kind in ("page", "api", "upload") or not _visible(entry):
                    continue
                if kind == "filter":
                    filters.append(dict(value=f"{name}.{key}", label=entry["label"]))
                else:
                    controls.append(dict(kind=kind, label=entry["label"], placement=entry.get("placement"), url=url_for(
                        "addon_ui.invoke", name=name, kind=kind, key=key)))
    token = ""
    if controls or settings or request.blueprint == routes.name or request.endpoint in ('settings_page', 'upload_page'):
        token = session.setdefault("addon_ui_token", secrets.token_hex(32))
    return dict(addon_filters=filters, addon_nav=nav, addon_controls=controls, addon_tabs=settings, addon_ui_token=token)


def _entry(name, kind, key):
    registration = addons.registrations.get(name)
    entry = registration.ui.entries.get((kind, key)) if registration else None
    if not entry:
        abort(404)
    if registration.ui.admin_only and not _allowed("admin"):
        abort(403)
    if not _visible(entry):
        abort(403)
    return entry


def library_filter(value):
    name, _, key = value.partition(".")
    entry = _entry(name, "filter", key)
    try:
        ids = list(islice(entry["callback"](), 10001))
        if len(ids) > 10000 or any(not isinstance(i, str) or not re.fullmatch("[0-9A-Fa-f]{16}", i) for i in ids):
            raise ValueError("Expected up to 10000 title IDs")
        return {i.upper() for i in ids}
    except (Exception, SystemExit):
        current_app.logger.exception("Add-on library filter failed for %s", value)
        abort(500)


@routes.after_request
def no_cache(response):
    response.headers["Cache-Control"] = "private, no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@routes.get("/<name>/pages/<page_id>")
def page(name, page_id):
    entry = _entry(name, "page", page_id)
    def asset_url(filename):
        return url_for("addon_ui.asset", name=name, page_id=page_id, filename=filename)

    fragment = ""
    if entry["template"]:
        fragment = render_template_string(entry["template"].read_text(encoding="utf-8"),
                                          addon_id=name, addon_asset=asset_url)
    return render_template("addon_page.html", title=entry["label"], addon_id=name,
                           addon_fragment=fragment, components=entry["components"],
                           styles=[asset_url(f) for f in entry["styles"]],
                           scripts=[asset_url(f) for f in entry["scripts"]])


@routes.get("/<name>/pages/<page_id>/assets/<path:filename>")
def asset(name, page_id, filename):
    target = _entry(name, "page", page_id)["assets"].get(filename)
    if not target:
        abort(404)
    return send_file(target, conditional=False)


@routes.post("/<name>/<kind>/<key>")
def invoke(name, kind, key):
    if kind in ("page", "filter"):
        abort(404)
    entry = _entry(name, kind, key)
    token = session.get("addon_ui_token", "")
    supplied = request.headers.get("X-Addon-UI-Token", "")
    if not token or not hmac.compare_digest(token.encode(), supplied.encode()):
        abort(403)
    args = ()
    if kind == "upload":
        if request.mimetype != "application/octet-stream":
            abort(415)
        limit = 8 * 1024 * 1024
        request.max_content_length = min(request.max_content_length or limit, limit)
        upload_id = request.headers.get("X-Upload-ID", "")
        index = request.headers.get("X-Upload-Index", "")
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", upload_id) or not re.fullmatch(r"[0-9]{1,9}", index):
            abort(400)
        block = request.get_data(cache=False)
        if not block:
            abort(400)
        args = (upload_id, int(index), block)
    else:
        request.max_content_length = 65536
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            abort(400)
    if kind in ("title", "tab"):
        title_id = payload.get("title_id")
        if not isinstance(title_id, str) or not re.fullmatch("[0-9A-Fa-f]{16}", title_id):
            abort(400)
        if not current_app.extensions["addon_title_allowed"](title_id.upper()):
            abort(403)
        args = (title_id.upper(),)
    elif kind == "download":
        from app.downloads.manager import get_downloads_state
        item = next((row for row in get_downloads_state()["pending"] if row["key"] == payload.get("key")), None)
        if not item:
            abort(404)
        args = (item,)
    elif kind == "api":
        args = (payload,)
    try:
        return jsonify(result=entry["callback"](*args))
    except (Exception, SystemExit):
        current_app.logger.exception("Add-on UI handler failed for %s/%s/%s", name, kind, key)
        return jsonify(error="The add-on could not complete this request."), 500
