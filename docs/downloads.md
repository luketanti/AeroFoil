[← AeroFoil](../README.md#documentation)

# Automatic update downloads

AeroFoil uses Prowlarr to find updates and sends each selected result to a client
that supports its protocol. Configure a torrent client, a Usenet client or both.
If you run AeroFoil in Docker, use service addresses reachable from inside the
container. Mount completed downloads where AeroFoil can read them.

Automatic searches target the newest non-ignored update above your installed version. Restore a version in title details to make it eligible again. Manual downloads remain available. The scheduler does not search for standalone DLC. It skips releases that list ignored DLC IDs and checks automatic downloads again before importing files. A bundle with incomplete metadata can still transfer ignored files to the download client.

## Setup

1. Open **Settings → Downloads** and select **Enable automatic downloads**.
2. On the **General** tab, configure the search schedule and filters.
   - **Search interval (minutes)**: how often AeroFoil will look for missing updates.
   - **Required terms**: case-insensitive, comma-separated title filters. **All terms** (the default) requires every term; **Any term** accepts a result containing at least one term. Leave this field blank to avoid title-term filtering.
   - **Blacklist terms**: case-insensitive, comma-separated terms that always exclude a result.
   - **Search prefix / suffix**: optional text added to search queries. Both are blank by default.
   - **Category/tag**: used to tag managed torrent downloads (default `aerofoil`).
3. Configure **Prowlarr**:
   - **Prowlarr URL** (e.g. `http://localhost:9696`)
   - **API Key**
   - **Indexer IDs** (optional, comma separated). If set, AeroFoil will limit searches to these indexers; leave blank to use all enabled Prowlarr indexers.
   - **Categories** (optional, comma separated). Leave blank to search without a Prowlarr category restriction.
   - Use **Test Prowlarr** to validate connectivity and indexer IDs (missing IDs show as warnings).
4. For torrents, configure the **Torrent Client** tab.
   - **Minimum seeders** defaults to `2`. Set it to `0` to include zero-seeder results.
   - **Client**: multiple clients are supported, including qBittorrent, Transmission, Deluge, rTorrent, and others listed in the Settings UI.
   - **Client URL** and credentials.
   - **Download path** (optional): if set, AeroFoil will warn if it doesn't exist or isn't writable.
   - **Remove finished torrents from client**: disable this to retain completed torrents for seeding.
   - **Use hardlinks instead of copying when seeding**: optional, and only used when completed torrents are retained. AeroFoil attempts a hardlink for each imported file, then safely falls back to copying if hardlinks are unavailable. The torrent client's download path and AeroFoil library path must be on the same share or volume—such as the shared-volume layout commonly used by Unraid Trash Guides setups—for hardlinks to work.
   - **Wait for Unpackerr to extract archives**: optional. When a finished torrent contains only archives (`.rar`, `.zip`, `.7z`), AeroFoil shows it as "Waiting for extraction" instead of stuck, and imports the files once [Unpackerr](https://github.com/unpackerr/unpackerr) has extracted them. Configure Unpackerr with a `[folder]` entry that watches the torrent download path (for example `UN_FOLDER_0_PATH=/data/downloads/aerofoil`) and leave `delete_original` off so the torrent can keep seeding. AeroFoil looks for the extracted files in the `<download>_unpackerred` folder (or in the download folder itself when `move_back` is on), waits for the output to stop changing, and gives up with a stuck status after the configured timeout. When the torrent is a single archive file, Unpackerr renames its output folder to the archive name without the extension (`Game.rar` is extracted to `Game`); AeroFoil only uses that folder when it contains Unpackerr's extraction log for the archive, so keep Unpackerr's `disable_log` off. After every extracted game file has been imported, AeroFoil removes the output folder; the original archives stay so the torrent keeps seeding. If only some files were imported, the folder is left in place: Unpackerr's own `delete_after` cleanup removes `_unpackerred` folders, but not the renamed folder of a single archive. The AeroFoil process must see the same download path as Unpackerr.
   - Use **Test torrent client** to validate connectivity.
5. For Usenet, configure the **Usenet Client** tab.
   - **Client**: multiple usenet clients are supported, including SABnzbd, NZBGet, Download Station, NZBVortex, and others listed in the Settings UI.
   - **Client URL** and **API Key**.
   - **SABnzbd category**: AeroFoil uses this to identify managed usenet downloads.
   - Use **Test usenet client** to validate connectivity.
6. Select **Save Settings**.

## Queue and imports

- Prowlarr is used for searching and ranking results; AeroFoil routes each match to the configured torrent or usenet client based on the result protocol.
- Warnings do not block tests; they highlight misconfigurations (e.g. missing indexer IDs or invalid download paths).
- The downloader runs on a schedule and respects the configured interval, skipping runs if the interval has not elapsed.
- Completed downloads are detected by torrent category/tag or SABnzbd category and trigger a library scan + refresh.
- Manual search results include protocol-aware filtering, and pending queue entries can be removed from the downloads page if they become stale.
- Rejected duplicate imports support two actions in Downloads:
  - `Delete file`: deletes the duplicate file from disk when a concrete local path is available.
  - `Remove`: dismisses the duplicate entry from the list without deleting files.
- The downloads page shows both pending queue state and active client summaries, adjusting torrent-only columns when only usenet activity is present.
- Successfully imported items are removed from the pending queue and no longer shown in Downloads (this page is for active/pending state, not historical completed items).
