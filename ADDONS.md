# AeroFoil add-ons

Admins can manage Python add-ons under **Settings → Add-ons** without editing environment variables. **Only enable code you trust.** An enabled package can read credentials, modify files, and use the network with AeroFoil's permissions. Grant admin access only to people you trust with the server. There is no sandbox or automatic dependency installer.

## Install from a ZIP

1. Choose a ZIP and click **Install**. Include `addon.json`, `__init__.py` and any supporting files at the archive root or inside one top-level folder. Use a stored or deflated ZIP up to 10 MiB, 512 entries and 32 MiB unpacked. Encrypted files and links are rejected.
2. Review the installed ID and click **Enable** to run its code. Installation alone leaves it disabled. Enablement persists across restarts in `config/installed_addons` under the application directory. Keep this directory on a writable, persistent volume. The stock Docker Compose config mount covers it.
3. **Disable** removes the registered callbacks and clients immediately. Already running calls can finish. Finish pending downloads before disabling their client. To remove a package, disable it and click **Uninstall**. This permanently deletes its package files, including edits. Back up any custom data first. Duplicate IDs never overwrite an existing package.

Disabling cannot reverse arbitrary Python side effects such as threads an add-on started. Restart the server to clear those. Live registration targets AeroFoil's default single-process server. If using multiple worker processes, restart them together after changes.

### Update an installed add-on

1. Finish any running transfers and back up custom files inside the package, such as a locally edited catalog. The ZIP replaces the entire package directory.
2. In **Settings → Add-ons**, click **Update ZIP** beside the installed add-on, select its new ZIP and confirm. Use the same manifest ID. **Install** still refuses duplicate IDs. Server-managed packages must be updated on the server.
3. Check the status and review new settings. Saved values, credentials and the **Admin-only UI** choice are kept. New fields start with their declared defaults. Enabled packages reload immediately. Disabled packages stay disabled and their code runs only on enablement.

AeroFoil checks the ZIP, manifest, entry point syntax and saved settings before replacement. If loading an enabled replacement fails, AeroFoil restores the previous package and tries to restart it. Rollback cannot undo external side effects from Python code. Use only trusted updates.

### Try the local catalog

Zip the [local_catalog](examples/addons/local_catalog) folder, install it, enable it and search Downloads for `Example Release` without extra search terms or filters. The sample URL uses the reserved .invalid domain. The Catalog page refuses to queue the sample. Open **Settings → Local catalog** to point the add-on to a folder containing your own catalog.json, choose a download destination, or configure reports. The Catalog guide is available to signed-in users unless the admin-only restriction is enabled. Replace the sample data with your own catalog before queueing anything.

Open the example's **Settings** and enable reports after rebuilds or set an hourly interval. Both triggers are off by default. Reports log missing update and DLC counts and can include the pending download count. Select Telegram with a bot token and chat ID or Discord with an HTTPS Discord webhook URL to send these counts externally. The default **Log only** setting sends nothing. The example never queues a download automatically.

### Existing server-managed packages

Packages explicitly listed in `AEROFOIL_ADDONS` continue to load from `AEROFOIL_ADDONS_DIR` (default `config/addons` under the application directory). They appear as **Server managed** and have server-controlled activation and removal. Their declared preferences can be edited in Settings. Server-managed IDs take precedence over ZIP packages with the same ID.

## Write an add-on for API 1

Use a folder named after your ID. IDs and provider and client names start with a lowercase ASCII letter and contain up to 63 lowercase letters, digits or underscores. Include an `addon.json` manifest like `{"id": "my_provider", "api": 1}`. The folder name and ID must match. Define `register(api)` in `__init__.py`. Relative imports work inside the package.

```python
import logging


def register(api):
    api.on_library_change(on_change)


def on_change():
    logging.getLogger(__name__).info("Library rebuild completed")
```

Registration runs when enabled and at startup for enabled packages. Register callbacks here and defer I/O until needed. Failed registrations are logged and skipped. Duplicate search names and conflicting client types reject the entire registration. The first successful registration wins. Declare secret fields for credentials. Callbacks run synchronously and may be called from multiple threads. Set network timeouts and keep handlers short.

### Settings and credentials

Open **Settings → Add-ons**, choose **Settings** beside a package, change its values and click **Save settings**. You can configure a disabled package before its first run. Saving an active package reloads it and replaces its scheduled jobs. If the new configuration fails to load, AeroFoil attempts to restore the previous one.

Declare fields in `addon.json`. The [example manifest](examples/addons/local_catalog/addon.json) includes every control.

```json
{
  "id": "library_report",
  "api": 1,
  "settings": {
    "hours": {"type": "integer", "label": "Interval in hours", "min": 1, "max": 168, "default": 6},
    "after_scan": {"type": "boolean", "label": "Report after rebuilds", "default": false},
    "channel": {"type": "select", "options": ["Log", "Webhook"], "default": "Log"},
    "label": {"type": "text", "default": "Library"},
    "api_key": {"type": "secret", "label": "API key"}
  }
}
```

Read values from the read-only mapping `api.settings`. Field names follow the add-on ID rules. A manifest can declare up to 40 fields. Labels default to field names. Text and secret fields allow 4,096 characters and default to empty strings. Boolean fields default to false, selects to the first option, and integers to zero within the declared bounds or the closest bound.

Secret fields show whether a value has been saved. Leave the field blank to keep it or select **Clear saved value** to remove it. Never ship a secret in the manifest or log its value. Secrets are stored **in plaintext on disk** alongside other values. Restrict access to configuration files and backups. ZIP installations use `config/installed_addons/<id>/settings.json`, which is deleted on uninstall. Server-managed packages use `config/addon_settings/<id>.json`.

### Recurring jobs and library events

Pair the manifest above with this `__init__.py` for a simple log report. The bundled local catalog shows how to add delivery options.

```python
import logging


def register(api):
    def report():
        updates = api.library.get_missing_updates()
        dlc = api.library.get_missing_dlc()
        logging.getLogger(__name__).info(
            "%s has %d missing updates and %d missing DLC items",
            api.settings["label"], len(updates), len(dlc)
        )

    api.scheduler.every(hours=api.settings["hours"], callback=report)
    if api.settings["after_scan"]:
        api.on_library_change(report)
```

Register jobs during `register(api)`. Combine `hours` and `minutes` for intervals from one minute through 365 days. The first run occurs after one interval. AeroFoil skips overlapping ticks of the same job. Jobs run inside the Flask application context. Disabling an add-on cancels future ticks. Re-enabling, reloading settings or restarting starts a fresh interval.

`api.on_library_change(callback)` runs after a successful library rebuild. The callback takes no arguments. A failure is logged and the remaining listeners still run. A rebuild and scheduled job can overlap, so protect shared state and avoid slow operations in rebuild listeners.

### Library queries

Use these methods inside callbacks. They return plain data. Title IDs are strings, and version numbers are integers. Library completeness depends on the local catalog and the latest library scan.

| Method | Result |
| --- | --- |
| `api.library.get_titles()` | List of dictionaries containing `title_id`, `name`, `have_base`, `up_to_date`, and `complete` |
| `api.library.get_title(title_id)` | Same fields plus a copy of `metadata`, or `None` if absent |
| `api.library.get_installed_versions(title_id)` | Owned content with `app_id`, `app_type`, and `version` |
| `api.library.get_files(title_id)` | Distinct associated files with `id`, `library_id`, `filepath`, `filename`, `size`, and `compressed` |
| `api.library.get_missing_updates()` | Highest outstanding update per owned base title with `title_id`, `title_name`, and `version` |
| `api.library.get_missing_dlc()` | Missing or outdated DLC with `title_id`, `app_id`, `name`, `version` and `owned_version`. Either version may be `None` when unknown or absent. |

Missing-content queries respect ignored versions. Neither query starts a download.

### Metadata and maintenance

Call `api.register_metadata_provider(callback)` during registration. The callback receives `(title_id, metadata)` and returns a dictionary of extra fields or `None`. Supported fields are nonempty strings for `name`, `description`, `category`, `iconUrl` and `bannerUrl`. The app applies manual title overrides last. The callback runs during title lookups. Keep it fast and use a local cache for remote data. Existing cached views may need a rebuild.

To run the built-in maintenance routine on an interval, register `api.scheduler.every(hours=24, callback=api.library.run_maintenance)`. This uses the server's automatic maintenance settings, including file organization and potential deletion of older updates. It skips work when automatic maintenance is disabled or a conversion is running. Avoid invoking it from a rebuild listener because maintenance can trigger another rebuild.

### Queueing downloads

`api.downloads.get_queue()` refreshes download client status and returns a snapshot with `running`, `last_run`, `pending`, `completed`, `duplicates`, and `warnings`. Poll at a reasonable interval. Check pending entries before queueing items from recurring jobs.

```python
def queue_update(api, update, result):
    return api.downloads.queue(
        result["download_url"],
        protocol=result["protocol"],
        expected_name=result["title"],
        title_id=update["title_id"],
        expected_version=update["version"],
        update_only=True,
    )
```

The URL is required. All keyword arguments are optional. Supply `protocol="torrent"` or `protocol="usenet"` for URLs whose type cannot be inferred. For DLC use `dlc_only=True` instead of `update_only=True`. Queueing uses the configured client, returns `(ok, message)` and tracks successful submissions in AeroFoil. Only queue a result after verifying its title, version and content type.

### Extend the web UI

Register controls in `register(api)`. The registry publishes them only after the whole add-on loads. Disabling removes its handlers immediately. Open pages see changes on their next load. The Settings page refreshes its tabs and navigation after management actions. The [example package](examples/addons/local_catalog) includes a catalog page, searchable results, queue confirmation, a user guide, library and download controls, and a dedicated settings section.

### Permissions

Pages, API endpoints, widgets, title tabs and actions default to `permission="admin"`. Choose the narrowest access that works. Navigation inherits its page's permission. Page assets, individual actions and API requests are checked on the server even when called directly.

| Permission | Who can use it |
| --- | --- |
| `admin` | Users with admin access |
| `user` | Signed-in users whose accounts are not frozen |
| `shop` | Users with shop access |
| `backup` | Users with backup access |
| `cheats` | Users with cheat access |

Settings and download actions always require admin access. No add-on UI is available anonymously. In **Settings → Add-ons**, check **Admin-only UI** on a ZIP package to additionally require administrator access for all of its UI. This choice persists across restarts. Clearing it restores the developer's permissions. It never grants access that the package withheld.

These checks protect routes. Enabled Python, JavaScript and templates still run as trusted code. A custom endpoint does not inherit the permission of the page that calls it. Validate every payload and enforce appropriate ownership and content filters yourself in custom endpoints. Never expose API keys, private files, or unrestricted library records to regular users. The built-in title controls check the user's rating cap before calling an add-on.

### A page without HTML

```python
def register(api):
    ui = api.ui
    ui.add_endpoint("count", lambda payload: {
        "message": f"{len(api.library.get_missing_updates())} missing updates"
    })
    ui.add_page("overview", label="Library checks", components=[
        {"type": "text", "value": "Check the latest library scan."},
        {"type": "metric", "label": "Source", "value": "Local library"},
        {"type": "button", "label": "Check updates", "endpoint": "count"},
    ])
    ui.add_nav_item("Library checks", page="overview", icon="bi-collection")
```

Component buttons and their endpoints must have the same permission. Use a Bootstrap icon class such as `bi-puzzle`. IDs use the same format as package IDs and must be unique within each component kind in the package. Two packages can use the same page ID.

### Pages, static assets and custom endpoints

```python
def register(api):
    ui = api.ui
    ui.add_page("search", template="search.html", label="Search",
                scripts=["search.js"], styles=["search.css"])
    ui.add_nav_item("Search", page="search", icon="bi-search")
    ui.add_endpoint("lookup", lookup)


def lookup(payload):
    query = str(payload.get("query", "")).strip()
    return {"message": f"Looking for {query}"}
```

Place HTML in `templates/` and JS and CSS in `static/` inside the ZIP. Pages live at `/addons/<id>/pages/<page>`. The host renders the template as an autoescaped Jinja fragment inside its existing Bootstrap layout. It receives `addon_id` and `addon_asset(filename)`. Only explicitly listed JS and CSS files are served under the page's `assets/` route. Scope CSS to `#addonPage`. Scripts load after the fragment.

Use the page helper from your script. It posts a JSON object to `/addons/<id>/api/<endpoint>`, includes the session token, and returns the decoded callback result. The request size limit is 64 KiB.

```javascript
const result = await AeroFoil.api("lookup", {query: "Example"});
AeroFoil.toast(result.message);
```

Use `AeroFoil.toast(message, true)` for errors. Render dynamic text using `textContent`. The [sample JavaScript](examples/addons/local_catalog/static/catalog.js) shows a complete search and queue workflow.

### Binary uploads for staged imports

Register an admin-only receiver with `api.ui.add_upload_endpoint("block", receive)`. The page calls `await AeroFoil.upload("block", uploadId, index, blob, signal)` to POST up to 8 MiB of raw bytes to `/addons/<id>/upload/block`. The abort signal is optional. The handler receives `(upload_id, index, block)` as a string, integer and bytes. Use a server-generated upload ID of 1–128 ASCII letters, digits, underscores or hyphens and a nonnegative block index of up to nine digits. Session and admin checks happen before the body is read.

Use small JSON calls to start, finish and cancel. Check the ID, size, index and destination on the server. Write into `api.locations.temporary_directory()`, clean up abandoned uploads, validate the result and publish only completed packages with `api.library.publish_file()`. Binary calls do not automatically publish or scan files. Keep the 64 KiB JSON fallback for older hosts by checking both `hasattr(api.ui, "add_upload_endpoint")` and `typeof AeroFoil.upload === "function"`. Reverse proxies must allow the negotiated block size.

### Built-in placements

All the following methods accept a label, a callable and an optional unique `id=`. Give each control its own ID when adding more than one of the same kind. Return a string or a dictionary with `message`. Widgets, title tabs and declarative buttons also support numeric `progress` from 0 to 100. Actions show a toast. The host displays a busy indicator while each request runs.

| Registration | Placement and callback arguments |
| --- | --- |
| `api.ui.add_library_action(label, callback)` | Library toolbar button, no arguments |
| `api.ui.add_widget(label, callback)` | Library dashboard above the filters, no arguments. Runs on page load, so keep it fast and read-only. |
| `api.ui.add_title_action(label, callback)` | Right-click menu on cards, icons and list rows, plus a button in title details. Receives the base title ID. |
| `api.ui.add_title_tab(label, callback)` | Title details tab, receives the base title ID on selection |
| `api.ui.add_download_action(label, callback)` | Pending queue row, receives the current server-side queue item |
| `api.ui.add_settings_tab(label)` | One admin sidebar section containing the package's manifest fields. No callback. Requires at least one field. |

### File locations

Declare path fields in the manifest's `settings` object. Use absolute paths visible to the server or container. Empty paths disable the location.

```json
{
  "library_root": {"type": "path", "role": "library", "label": "Additional library"},
  "inbox": {"type": "path", "role": "watch", "label": "Catalog inbox"},
  "target": {"type": "path", "role": "download", "label": "Download destination"}
}
```

- `api.locations.get("inbox")` returns a Python `Path` or `None`. Pass a second argument to require a specific role.
- A library field offers **Add to AeroFoil library**. Saving a field alone never changes the core library. Confirming the separate action adds the path to AeroFoil's normal library configuration and watcher. It remains there after uninstall.
- Register `api.locations.watch("inbox", callback, minutes=5)` during registration. The callback receives the directory on the first poll and after changes to immediate regular files, measured by name, size and modification time. Subdirectories and symbolic links are skipped. Disabling removes the polling job.
- Pass `destination="target"` to `api.downloads.queue(...)` to override the path for one submission. Use a location the download client can access. Missing destinations and clients without path support return a failure. The default destination stays unchanged.

### Staging downloads and publishing completed files

For an add-on that downloads its own files, declare a destination in the manifest's `settings` object. The manager builds the selector from AeroFoil's configured library paths. This role is separate from the optional download client path override.

```json
{
  "destination": {
    "type": "path",
    "role": "library_destination",
    "label": "Library for completed downloads"
  }
}
```

```python
def save_package(api, receive_and_validate, filename, stop):
    folder = api.locations.get("destination", "library_destination")
    if folder is None:
        raise ValueError("Select an AeroFoil library first")
    with api.locations.temporary_directory() as work:
        package = work / "checked"
        receive_and_validate(package)
        return api.library.publish_file(package, folder, filename, cancelled=stop.is_set)
```

The example expects a callback that writes a validated package to the given path, a final filename such as `Example Release.nsp`, and a threading event for cancellation. The add-on is responsible for validating the content, including archive entry types, size limits and available space. Use filenames you control and avoid extracting arbitrary archive paths into a library.

- `api.locations.temporary_directory()` yields a new `Path` for one job. Its files are removed when the context exits, including after exceptions or cancellation. Use a separate context for each concurrent transfer.
- `api.locations.get_staging_dir()` returns the persistent per-add-on root under the effective conversion staging directory, or `app/data/tmp/addons/<id>` when that setting is empty. The configured layout is `<staging>/addons/<id>`. Direct writes to that root require your own cleanup. Staging inside a configured library is rejected.
- `api.locations.library_paths()` returns configured paths as a list of `Path` objects. These filesystem methods work in worker threads without Flask context. `api.library.get_libraries()` returns database records with `id` and `path` inside a request or scheduled callback.
- `api.library.publish_file(source, library_path, filename, cancelled=None)` moves a staged file into an existing configured library and returns the final `Path`. Use a bare supported package filename. Existing files raise `FileExistsError`. A cancellation callback returning true raises `concurrent.futures.CancelledError`. This operation checks the path and extension, not package contents.
- Across volumes, publication uses an intermediate hidden `.part` file in the library. Allow space for both copies. Only the completed package receives the final extension for normal watcher pickup. On POSIX, the library filesystem must support hard links. Windows uses a non-replacing rename.
- `api.locations.seven_zip()` returns the path to the command-line executable or `None`. Use an argument list with `subprocess` and bounded extraction. The production and development Docker images include Debian's [7zip-rar plug-in](https://packages.debian.org/trixie/7zip-rar) and the compatible `7z` command. Debian's [standalone 7zz](https://packages.debian.org/trixie/utils/7zip-standalone) cannot load that plug-in. For native installations install a RAR-capable 7-Zip and check for Rar and Rar5 in `7z i`. Windows also checks the standard Program Files installation.

## Download integrations

### Search providers

Call `api.register_search_provider("my_provider", search)`. The callback `search(query, *, limit, timeout_seconds)` returns an iterable of dictionaries. Each needs a string `title`, a `protocol` of `torrent` or `usenet`, and a `download_url` using HTTP, HTTPS, or a magnet link. Optional numeric fields are `size` in bytes, `seeders`, `leechers`, and `age_minutes`. The provider name appears as the indexer. Return only URLs you intend users to see.

AeroFoil queries enabled providers alongside Prowlarr when configured. The Prowlarr timeout and search limit settings apply per provider. Prowlarr indexer and category IDs stay with Prowlarr. Existing filtering, version selection and queue rules apply to the combined results. A failed provider is logged and other providers still run. Search works without a download client. Queueing needs a matching client.

### Download clients

Pass an implemented [DownloadClientAdapter](app/downloads/client.py) to `api.register_download_client(adapter)`. Choose a unique `client_type` across both protocols. The client appears in the Downloads settings dropdown when enabled. Torrent clients use URL, username and password. Usenet clients use URL and API key. The adapter's capability flags describe category, path, deletion and history support.

Supply all seven callbacks. Each receives the client type as its first positional argument and a `timeout_seconds` keyword.

| Callback | Additional arguments | Return value |
| --- | --- | --- |
| `test_fn` | Keywords `url`, `username`, `password`, `api_key` | `(ok, message)` |
| `queue_fn` | Client config dict, download URL, `**options` for name and version filters | `(ok, message, item_id)` |
| `list_active_fn`, `list_completed_fn`, `list_history_fn` | Client config dict | List of job dicts using the built-in protocol format |
| `remove_active_fn`, `remove_completed_fn` | Client config dict, item ID, keyword `delete_files` | `(ok, message)` |

Keep job IDs stable across queue and status calls. See the [torrent](app/downloads/torrent_client.py) and [Usenet](app/downloads/usenet_client.py) implementations for job fields. Handle expected errors inside client callbacks. Respect `delete_files=False` and report unsupported operations as failures.

