[← AeroFoil](../README.md#documentation)

# Users and permissions

## User administration

[Create the first admin](../README.md#first-sign-in) from the server or its
private network. Open **Admin → Users** to add accounts and manage permissions.
Check each user's shop, backup and cheat access before sharing the server.

## Content rating controls (ESRB)

AeroFoil can restrict each user's catalog and downloads using the ESRB age rating supplied by TitleDB. The restriction is applied per user: users without a maximum rating remain unrestricted.

The available maximum ratings are:

- `Everyone (E)` — 0
- `Everyone 10+ (E10+)` — 10
- `Teen (T)` — 13
- `Mature 17+ (M)` — 17
- `Adults Only (AO)` — 18

When a user has a maximum rating, titles above that limit are hidden from the web library, discovery sections, and the Tinfoil/Remote catalog. Direct download requests for blocked content are also rejected.

### Setup

1. Open **Admin → Users** and create or edit the account you want to restrict.
2. Set **Max rating** to the highest ESRB tier that user may access. Select **No limit** to leave the user unrestricted.
3. In **Settings → Shop → Access And Delivery**, choose whether **Hide unrated titles from age-capped users** should remain enabled. It is enabled by default and recommended for child accounts.

With that option enabled, homebrew, unidentified files, and titles without a known TitleDB rating are hidden from users who have a maximum rating. Disable it only if you want unrated content to remain visible to those users.

## Requests

AeroFoil supports title request tracking across users:

- A game request entry is shared by title, and multiple users can be linked to that request.
- Users can view their own requests and current request state in the Web UI.
- Admins can review all requests, run download search from request entries, deny requests, and delete requests.
- Open requests are automatically closed when the title becomes available in the library.

## Save backups (Save Sync)

AeroFoil supports per-user save backup management when the user has the **Backup** flag enabled:

- Save archives are stored per user under `data/saves/.accounts/<account-key>/`.
- Multiple backup versions per title and save type are supported. Account saves and shared device saves have separate histories, extracted `latest/` directories, and `_latest.zip` caches.
- Typed backups use `data/saves/.accounts/<account-key>/<title_id>/<account|device>/`. Existing untyped files remain in their original locations and are reported as `unknown`; no database migration or automatic type guessing is performed.
- In the web upload form, select Account, Device (shared), or Unknown / legacy. To classify an old backup, download it and reupload it with the correct type. CyberFoil will not restore an untyped backup automatically.
- Each uploaded version can include a note.
- Backups can be uploaded, downloaded, or deleted from:
  - CyberFoil `Saves` section,
  - AeroFoil web page `Save Data Backups` (title picker + upload, download, delete).

### Upgrading from username-based save folders

Back up both the database and `data/saves/` before upgrading. Keep them together
when restoring. Each account uses its existing permanent key (`user.addon_key`).
Renaming an account keeps its saves. Recreating a deleted account gives it a new key.

On first startup with an existing saves directory, AeroFoil moves a legacy folder
only when its name exactly matches one account's old sanitized folder name and no
other account matches ignoring case. This uses the accounts present before startup
creates any new users. The folder contents and backup types stay unchanged.

Shared, unmatched, or failed moves remain in place and are logged for manual
review. No account can access those folders through Save Sync. The presence of
`.accounts/` prevents automatic retries, even after an interrupted migration.
Do not delete it to retry. If backups are missing, stop AeroFoil, verify ownership
from your records, and copy only confirmed saves into the correct account folder.
Check for newer saves before copying and never overwrite them. Keep disputed
files separate until you can confirm ownership.

See the [Save Sync API](api.md#save-sync) for client integration.

## Cheats

AeroFoil includes an admin Cheat Manager under **Content → Cheats** for Atmosphère-compatible cheat files. Cheats are associated with a title ID and build ID, then stored as `<build-id>.txt`.

- Choose a title from the library search or enter a title ID manually for a title that is not yet in the library.
- Add a cheat by uploading a `.txt` file or pasting its text directly. An optional note is shown in the manager list.
- Download or delete individual cheat files from the list.
- Optionally sync a ZIP archive. The importer recognizes common structures, including `<title-id>/cheats/<build-id>.txt` and `atmosphere/contents/<title-id>/cheats/<build-id>.txt`.
- The [switch-cheats-db latest `titles_complete.zip`](https://github.com/HamletDuFromage/switch-cheats-db/releases/latest/download/titles_complete.zip) archive is a compatible sync source.

Enable **Show the Cheats section in CyberFoil** at the top of the manager and save the setting to advertise a versioned **Cheats** section to CyberFoil. Only cheats whose title has an owned base title in the library are included in that section.

Cheat management is admin-only. In **Users**, enable the **Cheats** permission for each account that may browse or download cheats from a private shop. Disabling it hides the CyberFoil Cheats section and denies the cheat APIs for that user. Public shops cannot apply this permission because requests have no per-user identity.
