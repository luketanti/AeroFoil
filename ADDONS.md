# AeroFoil add-ons

Admins can manage Python add-ons under **Settings → Add-ons** without editing environment variables. **Only enable code you trust.** An enabled package can read credentials, modify files, and use the network with AeroFoil's permissions. Grant admin access only to people you trust with the server. There is no sandbox or automatic dependency installer.

## Install from a ZIP

1. Choose a ZIP and click **Install**. Include `addon.json`, `__init__.py` and any supporting files at the archive root or inside one top-level folder. Use a stored or deflated ZIP up to 10 MiB, 512 entries and 32 MiB unpacked. Encrypted files and links are rejected.
2. Review the installed ID and click **Enable** to run its code. Installation alone leaves it disabled. Enablement persists across restarts in `config/installed_addons` under the application directory. Keep this directory on a writable, persistent volume. The stock Docker Compose config mount covers it.
3. **Disable** removes the registered callbacks and clients immediately. Already running calls can finish. Finish pending downloads before disabling their client. To remove a package, disable it and click **Uninstall**. This permanently deletes its package files, settings and stored data for all accounts. Back up any custom data first. Duplicate IDs never overwrite an existing package.

Disabling cannot reverse arbitrary Python side effects such as threads an add-on started. Restart the server to clear those. Live registration targets AeroFoil's default single-process server. If using multiple worker processes, restart them together after changes.

### Update an installed add-on

1. Finish any running transfers and back up custom files inside the package, such as a locally edited catalog. The ZIP replaces the entire package directory.
2. In **Settings → Add-ons**, click **Update ZIP** beside the installed add-on, select its new ZIP and confirm. Use the same manifest ID. **Install** still refuses duplicate IDs. Server-managed packages must be updated on the server.
3. Check the status and review new settings. Stored add-on data, saved values, credentials and the **Admin-only UI** choice are kept. New fields start with their declared defaults. Enabled packages reload immediately. Disabled packages stay disabled and their code runs only on enablement.

AeroFoil checks the ZIP, manifest, entry point syntax and saved settings before replacement. If loading an enabled replacement fails, AeroFoil restores the previous package and tries to restart it. Rollback cannot undo external side effects from Python code. Use only trusted updates.

### Try Personal shelf

1. Zip [personal_shelf](examples/addons/personal_shelf), install it in **Settings → Add-ons** and click **Enable**.
2. Sign in with **Shop** access and reload **Library**. Open **All collections** next to **Filters** to find **My shelf**. Each account starts with an empty shelf.
3. With **All collections** selected, right-click a title or open its details and choose **Toggle My shelf**. Use the same action to remove it.
4. Choose **All collections → My shelf** to see saved titles. The **My shelf** tab in title details shows membership, and **Profile** shows your count.

If you only see the settings tab, check the account's **Shop** permission in **Admin → Users**. For non-admin accounts, also check that **Admin-only UI** is off for this add-on.

The **Personal shelf** settings tab controls optional activity tracking. Turning tracking on shows aggregate counts on **Activity**. Only events observed while tracking is enabled count. Switching tracking off retains the totals.

The example works independently of download providers. With both examples enabled, the Local catalog library widget also reads the current viewer's shelf count through an optional service.

### Try the local catalog

Zip the [local_catalog](examples/addons/local_catalog) folder, install it, enable it and search Downloads for `Example Release` without extra search terms or filters. The sample URL uses the reserved .invalid domain. The Catalog page refuses to queue the sample. Open **Settings → Local catalog** to point the add-on to a folder containing your own catalog.json, choose a download destination, or configure reports. The Catalog guide is available to signed-in users unless the admin-only restriction is enabled. Replace the sample data with your own catalog before queueing anything.

Open the example's **Settings** and enable reports after rebuilds or set an hourly interval. Both triggers are off by default. Reports log missing update and DLC counts and can include the pending download count. Select Telegram with a bot token and chat ID or Discord with an HTTPS Discord webhook URL to send these counts externally. The default **Log only** setting sends nothing. The example never queues a download automatically.

### Existing server-managed packages

Packages explicitly listed in `AEROFOIL_ADDONS` continue to load from `AEROFOIL_ADDONS_DIR` (default `config/addons` under the application directory). They appear as **Server managed** and have server-controlled activation and removal. Their declared preferences can be edited in Settings. Server-managed IDs take precedence over ZIP packages with the same ID.

## Add-on versions

Set `"version": "1.0.0"` in `addon.json`. This is the add-on release. Keep `"api": 1` for the AeroFoil API level and keep the same `id` across releases. The manager reads the manifest, regardless of ZIP filename. A missing version displays as **Unversioned**. No migration is needed for packages without a version.

Use semantic versions up to 128 characters. Increase the patch for fixes, the minor for compatible features and the major for breaking changes. AeroFoil accepts `1.8` as equivalent to `1.8.0`. Use strings without a leading v. Prereleases sort before the final release, so `1.2.0-rc.2` precedes `1.2.0-rc.10` and both precede `1.2.0`. Build metadata such as `+local` displays but does not affect precedence. Numeric release components and numeric prerelease identifiers cannot have leading zeros.

**Update ZIP** previews the installed and selected releases before replacing files. Equal versions allow reinstalls. Downgrades and replacements that remove a version require explicit confirmation. Back up stored data before downgrading. Package rollback on activation failure does not reverse data changes made by add-on code.

Inside `register(api)`, read `api.version` for the declared string or `None` if omitted. Use `getattr(api, "version", None)` on older hosts. The SDK validator checks the same rules as AeroFoil.

## Write an add-on for API 1

### Standalone development kit

From the repository root, run `python tools/build_addon_sdk.py`. Give the resulting `.tmp/aerofoil-addon-sdk.zip` to a developer or AI agent. The SDK includes the developer manual, API signatures, type stubs, a mock host, four templates, three examples and offline tools. Rebuild it after changing the API or examples.

Extract the kit and follow its README. Run `python tools/validate_addon.py templates/minimal` and `python tools/package_addon.py templates/minimal` inside the extracted folder. Upload the resulting individual `dist/minimal.zip` through Settings. Keep the SDK itself outside AeroFoil's installed add-ons.

Use a folder named after your ID. IDs and provider and client names start with a lowercase ASCII letter and contain up to 63 lowercase letters, digits or underscores. Include an `addon.json` manifest like `{"id": "my_provider", "api": 1, "version": "1.0.0"}`. The folder name and ID must match. Define `register(api)` in `__init__.py`. Relative imports work inside the package.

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
  "version": "1.0.0",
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

### Account context and persistent data

`api.name` is the package ID. In a signed-in Flask request, `api.current_user()` returns a snapshot with `id` (string), `username`, `is_admin` and `permissions` (a list drawn from admin, shop, backup and cheats). Anonymous and background calls return `None`. Client sync requests can use separate authentication. Do not assume an event has a signed-in viewer or that the viewer owns the affected record.

Use manifest settings for administrator configuration. Use `api.storage` for JSON data that changes at runtime. Keys are nonempty strings. Shared data is the default. Pass `user=True` on **each** operation for account data. It requires a signed-in account and raises `PermissionError` without one.

```python
api.storage.set("layout", {"compact": True}, user=True)
layout = api.storage.get("layout", {}, user=True)
removed = api.storage.delete("layout", user=True)
count = api.storage.update("visits", lambda old: old + 1, 0)
```

`update(key, transform, default=None)` returns the new value. The transform runs inside a SQLite write transaction. Keep it short and avoid nested storage calls. A failed transform or serialization rolls back the write. Storage is plaintext. Keep credentials in secret settings.

ZIP packages have a separate `storage.sqlite3` beside their settings. Disabling, changing settings and updating preserve it. Uninstall deletes it for all accounts. Server-managed packages use `config/addon_data/<id>.sqlite3`. Back up data before upgrades. Package rollback does not revert storage writes. The database migration assigns existing users random storage keys. A recreated account cannot inherit its predecessor's data through a reused numeric ID. Deleting an account leaves its data inaccessible in add-on storage until removed with the package.

### Events and lifecycle

Subscribe during registration. A handler receives one independent dictionary per occurrence. Callbacks run synchronously in registration order in the current process. Exceptions are logged and later listeners still run. Recursive delivery of the same event and chains beyond 16 levels are skipped. There is no replay. Keep slow work out of request handlers.

| Event | Payload and timing |
| --- | --- |
| `library.rebuilt` | Empty dictionary at the existing library change notification |
| `library.uploaded` | `uploaded` and `skipped` counts after a library upload with at least one successful file |
| `requests.created`, `requests.joined` | `request_id`, `title_id` after a new request or new participant commits |
| `requests.denied`, `requests.deleted` | `request_id` after the admin change commits |
| `saves.created`, `saves.deleted` | `title_id`, `save_type`, `save_id` after a save upload or deletion. Creation includes `size` in bytes. |
| `settings.changed` | `section` is `library`, `download` or `metadata_sources` after the corresponding settings endpoint reloads configuration |

```python
def register(api):
    def record(event):
        api.storage.update("files", lambda n: n + event["uploaded"], 0)

    api.events.on("library.uploaded", record)
    api.events.on("addon.personal_shelf.changed", lambda event: print(event["count"]))
```

Publish a custom event from an active callback with `api.events.emit("changed", {"count": 3})`. Subscribers use `addon.<package_id>.changed`. Use lowercase identifiers separated by dots. Share only information other trusted packages need.

Register a zero-argument cleanup function with `api.on_disable(callback)`. Cleanup runs in reverse order when registration fails or AeroFoil deactivates the package, including reloads. It cannot guarantee cleanup after a crash. Save important state as it changes.

### Search hooks and services

Use `api.hooks.add_filter("library.search", callback)` to transform a nonempty library query before normalization. `titledb.search` affects the TitleDB search endpoint. Each callback receives the previous string. Exceptions, blanks and non-string results leave it unchanged. These hooks affect all users. They do not bypass the library's rating or ownership filters.

```python
def register(api):
    def alias(query):
        return "Example Title" if query.casefold() == "et" else query

    api.hooks.add_filter("library.search", alias)
    api.hooks.add_filter("titledb.search", alias)
```

An add-on can define its own text hook with `api.hooks.apply("label", text)`. Listeners register for `addon.<package_id>.label`.

For direct collaboration, export a callable with `api.services.provide("count", callback)`. Other active packages can use `api.services.available("personal_shelf", "count")` and `api.services.call("personal_shelf", "count")`. Additional positional and keyword arguments go directly to the provider. Resolve services when needed because activation order can change. A missing provider or service raises `LookupError`. Provider exceptions propagate. Avoid circular calls. These are trusted Python calls with no automatic UI permission checks. Check the caller's account before returning sensitive data.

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

### Shared library transfers

The built-in Upload page and admin add-on pages share `AeroFoil.library.upload`. It accepts a browser `File` and an existing destination library ID. The host checks admin access, the session token and transfer ownership on every request. Add-ons can populate a selector using an admin endpoint registered with `api.ui.add_endpoint("libraries", lambda payload: api.library.get_libraries())`. Keep filesystem paths private.

See [Upload Manager](examples/addons/upload_manager) for browser uploads, pause, resume, cancellation and server imports. [Local Catalog](examples/addons/local_catalog) includes a shorter example. Check `AeroFoil.library?.upload` and `hasattr(api.library, "import_file")` for older API 1 installations.

```javascript
const controller = new AbortController();
const result = await AeroFoil.library.upload(file, {
    libraryId: selectedId,
    signal: controller.signal,
    onProgress({stage, loaded, total, percent, bytesPerSecond, eta}) {
        status.textContent = stage + " " + percent.toFixed(1) + "%";
    }
});
AeroFoil.toast(result.message || "Saved " + result.name);
```

- **Tuning.** Omit `concurrency` and `chunkSize` for automatic defaults. The default worker count follows browser hardware concurrency up to six. Set `concurrency` to an integer from 1 to 32 to tune parallelism. Adaptive binary requests start at 4 MiB and grow or shrink with measured request duration. An explicit `chunkSize` in bytes must be a multiple of 256 KiB from 256 KiB to 64 MiB. HTTP 413 triggers smaller blocks down to 256 KiB. The last block can be smaller.
- **Progress.** Stages include `verifying`, `uploading`, `extracting`, `cancelling`, `processing`, `done` and `warning`. The optional progress `message` describes extraction. Speed is average bytes per second for this attempt. ETA is remaining seconds for the file or `null`. Network progress can reach 100% before processing completes. Await the promise. A warning means the file was saved but may require a library scan.
- **Pause and resume.** Call `controller.abort()` before processing and handle `AbortError`. Call upload again with the same file, library and a fresh signal. The client retries transient errors up to five times with backoff. The tab remembers the transfer ID in session storage. After a reload, reselect the same file with its original name, size and modification time. The browser verifies already received ranges using SHA-256 before sending missing bytes. Reselection requires Web Crypto in a secure context such as HTTPS or localhost. Over plain HTTP keep the original file selected. Closing the tab or clearing browser storage can lose the resume ID.
- **Cancel.** Abort first, wait for the upload promise to settle, then call `await AeroFoil.library.cancel(file, selectedId)`. This removes the partial file. Publication cannot be cancelled. A multi-file selection uploads files in order with parallel blocks per file. Completed files remain saved. Resume only outstanding files after reloading.
- **Storage.** The server writes disjoint ranges to a hidden `.aerofoil-*.part` file in the configured conversion staging directory, falling back to the selected library when staging is disabled. Each transfer retains its original location when resumed. Transfer metadata lives under `data/tmp/library-transfers.sqlite3`. Preserve both for restart recovery. The standalone server clears interrupted block reservations on startup. Hourly cleanup removes inactive transfers after 48 hours. Each transfer checks the supported extension, declared size, destination and complete byte coverage. These checks do not verify game content. Existing filenames receive a numeric suffix. Keep enough free space and allow hard links on POSIX library volumes.
- **Throughput.** There is no application bandwidth cap and no 64 GiB whole-file limit on this path. Actual speed depends on storage, CPU, browser connection limits, network and proxy settings. Allow PUT, GET, POST and DELETE under `/api/upload/transfers`. Proxies and WSGI servers may buffer requests or impose timeouts. Allow 64 MiB request bodies for the full adaptive range. The legacy multipart endpoint retains its existing 64 GiB per-file limit. Custom add-on binary endpoints described below keep their separate 8 MiB block limit.

#### Archive transfers

The standard Upload page and `AeroFoil.library.upload(file, options)` accept ZIP and RAR archives as well as individual packages. AeroFoil extracts beside the staged archive in a background worker and moves only validated packages into the library. Keep space for the archive and its expanded packages. RAR extraction needs RAR-capable 7-Zip. No fixed 64 GiB limit applies to either size.

The host extracts 1 to 128 NSP, NSZ, XCI or XCZ packages, flattens subfolders and ignores unrelated files. It checks paths, sizes and package headers before publishing. Duplicate package names in the archive are rejected. Existing destination files are preserved with numeric suffixes on new files. Use unencrypted archives and trusted content. Header checks cannot authenticate a package. Published files are processed as one batch. The archive and temporary files are cleaned up.

During cross-drive publication, `onProgress` includes a `move` object with `loaded`, `total` and `bytesPerSecond` for the package or extracted batch. The top-level byte counts still describe the upload. Pause and resume apply during transfer. During extraction you can cancel before publication. Interrupted extraction must restart with a fresh upload. The browser reports extraction through `onProgress` and rejects failed extraction with `error.archiveFailed`. The completion message includes the imported package count.

#### Multipart archive uploads

Select all volumes together in the standard Upload page or use an admin add-on with a multiple file input. Avoid an extension filter that hides numbered parts. The shared uploader sorts volumes numerically and groups them by case-insensitive base name. It accepts mixed selections through `groupFiles`. Each call to `upload` accepts one file, one array of files or one FileList representing a single set.

| Layout | Example selection | Server requirements |
| --- | --- | --- |
| Numbered RAR | `Example.part01.rar`, `Example.part02.rar` | RAR-capable 7-Zip |
| Classic RAR | `Example.rar`, `Example.r00`, `Example.r01` | RAR-capable 7-Zip |
| Split ZIP | `Example.z01`, `Example.z02`, `Example.zip` | 7-Zip |
| Byte-split archive | `Example.zip.001`, `Example.zip.002` or equivalent `.rar.001` files | Normal ZIP or RAR support |

```javascript
if (!AeroFoil.library?.groupFiles) throw new Error('Update AeroFoil for multipart uploads.');
for (const group of AeroFoil.library.groupFiles(input.files)) {
    const result = await AeroFoil.library.upload(group, {
        libraryId, signal,
        onProgress: p => console.log(p.stage, p.percent, p.message)
    });
    console.log(result.message || result.name);
}
```

Use the same group and library for resume or `AeroFoil.library.cancel(group, libraryId)`. One transfer covers the full set, including progress, retries, verification and extraction. Keep the original File objects for in-page resume. After reload, reselect the same parts over HTTPS. Numbered sets must start at 1. Supply up to 1000 non-empty volumes per set (classic RAR through `.y99`). Duplicate indices and gaps fail during grouping. A missing last volume may only be detected during extraction. `groupFiles` throws synchronously for invalid selections. The upload promise flags selection errors with `selectionInvalid`, rejected starts with `startRejected` and terminal extraction errors with `archiveFailed`.

Native extraction uses server-generated volume names. Byte-split files are read as one continuous archive. Both paths use the existing transfer engine and the same package checks and publication rules. The add-on staging API below takes a single file.

#### Custom archive staging

For custom handling on an admin add-on page use `AeroFoil.library.uploadArchive(file, options)`. This separate method stages the archive for the add-on to inspect, extract and import itself.

```javascript
const libraryId = Number(selectedId);
await AeroFoil.library.uploadArchive(file, {
    libraryId, signal, onProgress,
    async onStaged({transferId}) {
        const result = await AeroFoil.api("extract", {transferId, libraryId});
        if (result.error) throw new Error(result.error);
    }
});
```

Register an admin endpoint with `api.ui.add_endpoint("extract", extract)`. In the initiating administrator's request, use the following pattern. Handle an already accepted transfer ID idempotently before claiming it again.

```python
def extract(payload):
    library_id = payload["libraryId"]
    with api.locations.temporary_directory() as job:
        archive = api.library.claim_archive(payload["transferId"], library_id, job)
        # Inspect the archive, extract safely, and validate all packages here.
        for package in validated_packages(archive, job):
            api.library.import_file(package, library_id)
    return {"ok": True}
```

`validated_packages` is application code you supply. For long-running work acquire the archive in the request, transfer ownership of the temporary directory to a background worker, and close it in the worker's finally block. Keep a job ID for progress and cancellation. Never pass a browser-supplied path. Block traversal, links, unexpected entries and duplicate filenames. Limit metadata and member counts, verify sizes while streaming, check free space before extraction and reject unsupported formats. Use `api.locations.seven_zip()` for RAR support when available.

The shared uploader uses the same block options, retries, verification, pause and cancellation as individual packages. Reserve room in the add-on staging volume for both input and output. There is no 64 GiB archive limit. The server checks free space at start. The callback receives a receipt with `transferId`, `name` and state `staged` or `claimed` on a retry. The claim is single-use, bound to the session owner's account, add-on and library. Claimed paths are named archive.zip or archive.rar. The add-on controls cancellation after claiming. Unclaimed archives expire after 48 hours.

Check for both `AeroFoil.library?.uploadArchive` and `api.library.claim_archive` when supporting older builds. In SDK tests, set `api.library.archives[transfer_id, library_id] = ("archive.zip", fixture_bytes)` to simulate a one-time claim. Use a real isolated host to test access controls.

#### Import a server-side file

Use this for an existing download or extraction result. Only pass a completed nonempty supported package from the calling add-on's staging area. Never accept arbitrary server paths from a browser.

```python
# Use a selected ID from api.library.get_libraries().
target = api.library.import_file(
    source=downloaded_file,
    library_id=selected_id,
    filename="Example.nsp",
    organize=True,
    scan=True,
)
```

The optional filename defaults to the source name. The method returns a destination `Path`. It uses the same publication and cancellation rules as `publish_file`, including `cancelled=stop.is_set`. A conflicting filename raises `FileExistsError`. Same-volume publication avoids copying the file. Cross-volume imports copy through a hidden partial file. Library lookup and import can run in a registered add-on worker thread. The standard processing workflow scans the library, queues organization, refreshes metadata and emits `library.uploaded`. Set `scan=False` to omit the explicit scan and refresh or `organize=False` to skip queueing. The library watcher operates independently. If processing fails after publication, check the destination before retrying.

In Upload Manager, open the page to create `api.locations.get_staging_dir() / "ready"`. Place completed packages there and refresh to list them. Import moves the selected file. The example uses its own staging directory and cannot import another package's partial downloads.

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

### Page widgets, actions and collections

```python
api.ui.add_widget("Saved titles", summary, placement="profile", permission="shop")
api.ui.add_action("manage", "Check library", check_library)
api.ui.add_library_filter("My shelf", shelf, permission="shop")
```

Widgets and page actions take no arguments. Widgets load automatically. Use actions for changes. Both accept unique IDs per kind and default to admin access. The page permission also applies on direct calls.

| Placement | Additional permission |
| --- | --- |
| `library` (default widget), `requests` | Shop |
| `profile` | Signed-in, unfrozen |
| `saves` | Backup |
| `activity`, `manage`, `users`, `upload`, `cheats` | Admin |

An action can return `{"message": "Collection updated", "refresh_library": True}` to refresh the library from page one. A library filter is a read-only, zero-argument callback returning up to 10,000 base title IDs of 16 hexadecimal characters each. Use an empty iterable for an empty collection. AeroFoil applies the IDs alongside normal visibility and search rules before sorting and pagination. Filtered requests skip the shared count and order caches. The browser sends `addon_filter=<package_id>.<filter_id>` and cannot fetch the raw list through the action endpoint.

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
- `api.locations.library_paths()` returns configured paths as a list of `Path` objects. These filesystem methods work in worker threads without Flask context. `api.library.get_libraries()` returns database records with `id` and `path` inside a request, scheduled callback or registered add-on worker.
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

