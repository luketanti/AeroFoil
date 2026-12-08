# Download handling

Automatic update downloads and requested base games. Fixes #196 (rejected releases re-grabbed) and #197 (obfuscated NZBs deleted).

## Updates

| Stage | Rule | Code |
|---|---|---|
| Search | Skipped: titles with no ASCII name; remembered releases; releases posted >2 days before TitleDB's date for the version; releases starting with a longer library title's name. After a content rejection the next candidate is tried (max 3 per update per run); fallbacks must contain the game name as consecutive words. | `manager._search_and_queue` |
| Queue (SABnzbd) | Readable names: exact version kept, `.par2` always kept, DLC-named files never update candidates. Obfuscated (no version or bracketed app ID in any name): whole job kept if the release title passes the gate, else rejected and deleted with files. | `usenet_client._restrict_job_to_matching_update_files`, `add_nzb` |
| Title gate | `<game name> [version parts / title ID] Update…`, no other internal version token. | `prowlarr.release_title_names_update` |
| Import | Version from file name, else metadata; identity from metadata, else bracketed app ID. Another title's update: imported under its own identity if that base is in the library or the download. Wrong title, older version or no update file: release rejected, update left missing. | `manager._move_completed_in_titledb_session` |
| Rejected download | Tracked download with nothing new: deleted with its client item. Other duplicates stay listed in the UI. | `manager._process_tracked_completed_item_locked` |
| Client failure | Job `failed` in the client (remembered as `failed`) or SABnzbd job paused as `ENCRYPTED` (remembered as `rejected`): client item removed with files, entry cleared. Every 30 s and before each search. | `manager._clear_failed_pending_downloads` |
| Restore | SABnzbd jobs fetching their NZB or paused are not adopted; tracking a job drops its restored entry. History read by category, `limit=200` (SABnzbd default 10). | `manager._is_sab_job_being_queued`, `usenet_client.list_history` |

## Requested base games

Setting `downloads.request_downloads`: `enabled` (default off), `per_run` (0–50, default 5), `max_size_gb` (0 = no cap). Settings → Downloads → General.

| Stage | Rule | Code |
|---|---|---|
| Source | Open requests with an admin requester (created or **Approve**d by an admin), base not owned, not already tracked. | `title_requests.get_approved_base_requests` |
| Search | Release is the game name plus only tags (region, `PROPER`, `RF`, `<words> Edition`, `vX.Y`) before `NSW`: sequels, other platforms and add-ons (update/DLC/demo/unlocker) fail. Size cap; remembered and longer-library-title releases skipped. Regional (`MULTI`, `JPN`, …, or group `HR`) only when nothing else matches. No-match log counts each skip reason. | `prowlarr.release_title_names_base`, `manager._search_and_queue_base` |
| Track | Key `BASE:<title_id>`, `request_base: true`, whole NZB queued. | `manager._track_pending` |
| Import | Base must identify as the requested title ID, else download deleted and release remembered. Request closes once the base is owned (`Titles.have_base`). | `manager._identify_base_mismatch` |

## Files

| Case | Handling |
|---|---|
| `….nsp.hdf` | Real extension before `.hdf`. |
| `<Release>.hdf` | Type sniffed from the header: `PFS0` = NSP, `HEAD` at 0x100 = XCI (`utils.get_supported_content_extension`). |
| Identification of either | Temporary hardlink with the real extension (`manager._identify_download_file`); the identifier picks its parser by extension. Import renames the file. |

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
python -m unittest tests.test_download_release_rejections tests.test_download_request_bases
```
