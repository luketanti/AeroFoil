# Download handling

Automatic update downloads and requested base games. Fixes #196 (rejected releases re-grabbed) and #197 (obfuscated NZBs deleted).

## Updates

| Stage | Rule | Code |
|---|---|---|
| Search | Skipped: titles with no ASCII name; remembered releases; releases posted >2 days before TitleDB's date for the version; releases naming another library title (its name is longer, e.g. `Game: Sequel`, or the same length and not this game's, e.g. `Game 3` for `Game 2`). After a content rejection the next candidate is tried (max 3 per update per run); fallbacks must contain the game name as consecutive words. | `manager._search_and_queue` |
| Queue (SABnzbd) | Readable names: exact version kept, `.par2` always kept, DLC-named files never update candidates. Obfuscated (no version or bracketed app ID in any name): whole job kept if the release title passes the gate, else rejected and deleted with files. | `usenet_client._restrict_job_to_matching_update_files`, `add_nzb` |
| Title gate | `<game name> [version parts / title ID] Update…`, no other internal version token. | `prowlarr.release_title_names_update` |
| Import | Version from file name, else metadata; identity from metadata, else bracketed app ID. Another title's update: imported under its own identity if that base is in the library or the download. Wrong title, older version or no update file: release rejected, update left missing. | `manager._move_completed_in_titledb_session` |
| Rejected download | Tracked download with nothing new: deleted with its client item. Other duplicates stay listed in the UI. | `manager._process_tracked_completed_item_locked` |
| Client failure | Job `failed` in the client (remembered as `failed`) or SABnzbd job paused as `ENCRYPTED` (remembered as `rejected`): client item removed with files, entry cleared. Every 30 s and before each search. | `manager._clear_failed_pending_downloads` |
| Restore | SABnzbd jobs fetching their NZB or paused are not adopted; tracking a job drops its restored entry. History read by category, `limit=200` (SABnzbd default 10). | `manager._is_sab_job_being_queued`, `usenet_client.list_history` |

## Requested base games

Setting `downloads.request_downloads` (Settings → Downloads → General):

| Key | Default | Meaning |
|---|---|---|
| `enabled` | off | Search approved requests each download run. |
| `per_run` | 5 | Bases queued per run (0–50). Searches that find nothing do not count. |
| `searches_per_run` | 100 | Request searches per run (0–5000, 0 = all due). |
| `max_size_gb` | 0 | Size cap, 0 = none. |
| `allowed_tags` | `multi`, `hr` | Tags a release may carry (`multi`, group `hr`, `jpn` = JPN/JP, `cht` = CHT/CHS/CHN, `kor` = KOR/KR, `asia`). Unticked: never used. Ticked: only when no untagged release matches. |
| `decline_live_service` | on | Open requests for online-only games (`constants.LIVE_SERVICE_TITLES`, curated title IDs; TitleDB has no online-only flag) are denied each run instead of searched. |

Universal `required_terms` / `blacklist_terms` apply to base searches too.

| Stage | Rule | Code |
|---|---|---|
| Source | Open requests with an admin requester (created or **Approve**d by an admin), base not owned, not already tracked. Requesting a closed title reopens it; a denied title reopens only for an admin. | `title_requests.get_approved_base_requests`, `create_title_request` |
| Order | Never searched first (oldest request first), then least recently searched, up to `searches_per_run`. | `manager._select_due_requests` |
| Backoff | By consecutive no-result searches: 0–1 every run, 2 daily, 3 every 3 days, 4+ weekly. Each tier rotates over run slots (`crc32(title_id) % period`), so stale requests spread evenly across the period; a request overdue by a day is due. New requests and **Search now** skip it. State: `request_searches` in downloads_state.json. | `manager._request_search_due` |
| Name | Game name plus only tags (region, `PROPER`, `RF`, `<words> Edition`, `vX.Y`) before the platform: sequels, other platforms and add-ons (update/DLC/demo/unlocker) fail. | `prowlarr.release_title_names_base` |
| Skip | Disallowed tag, over size cap, another library title, remembered release. No-match log counts each reason. | `manager._search_and_queue_base`, `prowlarr.release_tags` |
| Track | Key `BASE:<title_id>`, `request_base: true`, whole NZB queued. | `manager._track_pending` |
| Import | Base must identify as the requested title ID, else download deleted and release remembered. Exception: a US/GB title ID with the same TitleDB name (another edition) is imported and the request closed. Request closes once the base is owned (`Titles.have_base`). | `manager._identify_base_mismatch`, `_english_edition_of` |

## Requests page

| Part | Behavior | Code |
|---|---|---|
| Browse | Base games from TitleDB: no demos (incl. unflagged kiosk/trial builds), DLC, updates or system titles. Index `data/titledb/catalog.index.sqlite3`, rebuilt when the titles file changes. Filters: search, genre (any/all), region (US, English regions, all), players, age rating, release years, publisher, max size, English, hide owned / requested / apps / online-only. Sorts: name, release, size, publisher, shuffle (seeded, stable while paging). Filters are kept in the URL. | `app/catalog.py`, `GET /api/requests/catalog`, `GET /api/requests/catalog/genres` |
| Request | One click; an admin's request is approved. Button: Request, Requested, Awaiting approval, Approve (admin), Request again, Downloading, In library, Online-only. | `POST /api/requests` |
| Requests tab | Buckets: awaiting approval, searching, downloading, fulfilled, declined; search, sort, 50 per page. Status line: last search (time, misses, result), remembered releases, pending download. | `GET /api/requests?page=` |
| Admin actions | Approve, **Search now** (one background search; refused during a download run), **Retry** (forget the title's remembered base releases and backoff), Prowlarr search, Deny, Delete. | `POST /api/requests/<id>/search-now`, `POST /api/requests/<id>/retry` |

## Files

| Case | Handling |
|---|---|
| `….nsp.hdf` | Real extension before `.hdf`. |
| `<Release>.hdf`, `<hash>.xci.json`, any other extension | Type from header: `PFS0` = NSP, `HEAD` at 0x100 = XCI. Downloads only; library scans still need a supported extension or `.hdf`. |
| No Switch content (e.g. only an `.exe`) | Release remembered as `rejected`, download deleted with its client item. `manager._move_completed_in_titledb_session`. |
| Identification | Temporary hardlink with the real extension (the identifier picks its parser by extension); import renames the file, dropping the fake suffix. `manager._download_content_extension`, `_identify_download_file`. |
| Organize | Imported files are moved to the naming template once identified; files imported during a library rebuild wait for the next one. `library.organize_pending_downloads`. |

## `rejected_releases` (downloads_state.json)

| Kind | Source | Scope | Match | TTL |
|---|---|---|---|---|
| `rejected` | content mismatch at queue or import; encrypted | title ID + version (0 for bases) | guid, or normalized title | 30 d |
| `failed` | client download failure | title ID, any version | guid, or normalized title + size ±1% + post time ±24 h (same post on another indexer; reposts are later) | 7 d |

Max 500 entries, pruned on load and lookup. Exposed as `get_downloads_state()["rejected_releases"]`.

## Limits

- Display versions (`v2.9.1`) are not mapped to internal versions (TitleDB and nx-versions list internal versions only); VENOM/SUXXORS payload names carry the internal version (`v-hades_ii_v393216.nsp`).
- SABnzbd keeps obfuscated names (par2 included) until unpack, so obfuscated jobs are verified at import.
- Untracked downloads are mapped to a title by name and may pick a regional title; the import identity check prevents mislabeling.
- Requests-page grabs (`manual:` entries) get no failed-job clearing or release memory.
- Obfuscated DLC NZBs are rejected; DLC is never automatic. Torrent file selection is unchanged.

## Tests

```bash
python -m unittest tests.test_download_release_rejections tests.test_download_request_bases tests.test_catalog tests.test_request_lifecycle
```
