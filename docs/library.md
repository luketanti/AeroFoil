[← AeroFoil](../README.md#documentation)

# Managing your library

## Scanning and identification

Open **Settings → Library → Library Paths**. Add the folders AeroFoil can access
and select **Scan library**. For Docker, use the path inside the container.
AeroFoil watches these folders for additions, changes, moves and deletions.
For network shares that miss changes, try [polling](configuration.md#storage-and-file-watching).

Choose the region and language under **Settings → Library**. These apply to all
users. For filename identification, include the title ID and version, for example
`Example Title [0100AAAABBBB0000][v65536].nsp`. You can also upload your console
keys under **Console keys** for content identification.

## Uploads

**Content → Upload** accepts individual NSP, NSZ, XCI, XCZ and NUP packages and ZIP or RAR archives without an add-on. The server extracts up to 128 packages per archive, validates the entire batch and scans the library once. Allow space for both the archive and extracted packages on the staging drive, or on the library drive if staging is disabled. Select all parts of a [multipart archive](../ADDONS.md#multipart-archive-uploads) together, in any order. Supported sets include `.part01.rar`, `.rar` with `.r00`, `.z01` with `.zip`, and byte-split `.zip.001` or `.rar.001`. Install 7-Zip for split ZIP volumes and RAR-capable 7-Zip for RAR.

The Upload page and add-ons share [resumable parallel transfers](../ADDONS.md#shared-library-transfers). Add-on pages can also use [ZIP and RAR staging](../ADDONS.md#archive-transfers). With staging enabled, uploads and archive extraction use the staging drive. Only completed packages transfer to the library. Across drives, each package is copied to a hidden `.part` file before receiving its final name. Transfers have no configured bandwidth cap. For reverse proxies allow PUT, GET, POST and DELETE under `/api/upload/transfers` and bodies up to 64 MiB.

### NUP packs

**NUP v1** packs can contain a base game, updates and DLC. AeroFoil indexes the package table without keys or unpacking game files. Embedded names, publisher, display version and icons provide fallback metadata. Choose **Package format → NUP** in the library to find packs. For a single standalone update with a base ID, AeroFoil infers base ownership when ExeFS contains main, main.npdm, rtld and sdk and RomFS includes data. This heuristic can also match updates that still need a separate base. The organizer keeps the pack together under `{title} [{title_id}]/NUP/` by default. You can customize the NUP folder and filename in library settings. Browser downloads serve the entire original file. NUP is excluded from console shop listings, NSZ conversion and automatic duplicate removal.

## Organization and conversion

Open **Content → Manage** to organize files, remove older updates, clean up
orphaned add-ons or convert NSP to NSZ and XCI to XCZ. Check the selected
library and files before running a deletion. Configure naming templates and
automatic maintenance in **Settings → Library**.

- Uses the installed Python `nsz` package (with progress output).
- Uses the console keys uploaded in **Settings → Library**.
- Optional conversion staging directory lets you run temporary conversion IO on a different disk/pool before finalizing output into the library path.
- Shows live status, per-file progress, and the current filename.
- Filters out files smaller than 50 MB from the manual conversion dropdown.
- The `Verbose` checkbox shows detailed task output; otherwise the task output stays clean.

### By Content Type

Keep the parent folder as the AeroFoil library path. In **Settings > Library**,
pause **Auto-maintain library** if you want to preview moves before the next
scheduled run. Under **Organization Naming**, select **By Content Type**.
This replaces the active template. Use **Add template** first to keep a custom layout.

In **Content > Manage**, run **Organize library** with **Dry run** checked.
Review the planned paths, then clear **Dry run** and run it again to move the files.
Point your frontend only at the library's `Base` folder.

- `Base/` contains base games directly.
- `Update/Example Title/` holds all update versions for that game.
- `DLC/Example Title/` holds its DLC files.

Filenames retain IDs and versions to distinguish releases. NUP packs stay intact
under `NUP/{title}/`. Other mapped types go under `Other/{title}/`, and unidentified
files stay in place. For scheduled organization, enable **Auto-maintain library**.
Leave **Delete older updates during maintenance** off to keep multiple versions.

## Library browser UI

- Card view: the Base/Update/DLC status icons are displayed above the action buttons.
- Icon view: the `Game info` button is shown as an overlay on the game tile.

### Discovery sections (`New` and `Recommended`)

The home-page discovery rows are generated from **owned BASE titles only** (not update/DLC rows), and only when a real library file is linked.

- `New`: sorted by most recent library file id (newest first), then the first items are used for the section.
- `Recommended`: a deterministic daily rotation weighted by local `download_count`. The titles currently visible at the front of `New` are placed after older candidates, so the two rows stay distinct whenever the library is large enough. No library or usage data is sent to an external service.

For the Web UI, these sections are returned through `/api/titles` as `discovery.newest` and `discovery.recommended`.

## Game info (TitleDB)

The `Game info` modal uses TitleDB metadata:

- `description`: shown as the game summary.
- `screenshots`: displayed in a grid; click a screenshot to open it larger.
- `DLC search`: admins can trigger a download search for related add-ons directly from the details flow.
- `Expand/Collapse toggle`: toggles the details card width (between standard `modal-lg` and `90vw` expanded layout) to provide more screen space when browsing. This preference is saved for the duration of the browser session.

AeroFoil reads descriptions and screenshots from the generated region TitleDB file, such as `titles.US.en.json`, downloaded in the TitleDB artifact. It does not download or read the separate raw `US.en.json` dataset.

> [!NOTE]
> On first boot, game titles may temporarily appear as `Unrecognized` while TitleDB is being downloaded in the background.
> Once the download finishes, refresh the page and names/metadata will appear.

## TitleDB sources and downloads

- **Settings → Metadata Sources** lists the primary TitleDB provider and optional supplemental providers. **nx-versions** is enabled by default to use the latest numeric update and DLC versions from [16BitWonder/nx-versions](https://github.com/16BitWonder/nx-versions). You can disable it in settings; an explicitly saved disabled setting is preserved.
- nx-versions supplements TitleDB version history; the highest known version wins. `FULL-CHANGELOG.md` provides fallback dates for versions whose release date is missing from TitleDB. These are the earliest dates nx-versions recorded each version, which may be later than the actual release. Known TitleDB dates take priority. It refreshes when saved as enabled and during scheduled metadata updates, independently of TitleDB download success. Failed refreshes retain validated cached data.
- Disabling nx-versions stops downloads and excludes its cache from metadata lookups. Version entries already added to the library database remain recorded.
- nx-versions refreshes use persisted HTTP validators (ETag/Last-Modified), allowing unchanged data to return without downloading the file again. Version lookups reuse a parsed in-memory cache. The changelog is downloaded and parsed once per source revision into a local SQLite date index; normal date lookups query this index without loading the full changelog. Unchanged source revisions skip the changelog download entirely.
- **Source updated** shows the upstream commit date for the dataset in use, in your local time: the TitleDB revision embedded in its artifacts, or the last commit changing nx-versions' `versions.txt`. These dates do not advance on unchanged refreshes. Small, cached GitHub commit metadata requests supply the dates; unavailable dates appear as **Unknown**.
- TitleDB artifacts are downloaded separately from the metadata dataset.
- Descriptions and screenshots come from the generated `titles.<region>.<language>.json` files in the TitleDB artifact and are stored in the local SQLite title index. Older indexes rebuild automatically; obsolete raw files such as `US.en.json` and their `.meta` files are ignored and can be removed.
- The TitleDB artifacts zip may be very large (multi-GB) depending on the upstream workflow output.
- During the compatibility grace period, TitleDB artifacts contain both plain `.json` files for older AeroFoil versions and individual `.json.zst` files compressed with Zstandard level 9. Updated versions prefer the compressed entries and restore local `.json` files. The workflow's `TITLEDB_KEEP_PLAIN_JSON` setting defaults to `true`; set it to `false` after users have upgraded to publish compressed-only JSON entries. ZIP compression stays enabled while legacy JSON copies are included.
