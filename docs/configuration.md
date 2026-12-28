[← AeroFoil](../README.md#documentation)

# Configuration and recovery

## Environment variables

New `AEROFOIL_*` variables are preferred. Legacy `OWNFOIL_*` names are still accepted for backward compatibility.

### Container and accounts

- `PUID` / `PGID`: control the user ID/group ID inside the container (default `1000:1000`).
- `USER_ADMIN_NAME` / `USER_ADMIN_PASSWORD`: create or update an admin user at startup (default: unset).
- `USER_GUEST_NAME` / `USER_GUEST_PASSWORD`: create or update a regular user at startup (default: unset).
- `AEROFOIL_REQUIRE_LIBRARY_MARKER` (default `false`): set to `true` for storage that can leave an empty mount directory after disconnecting. First create an empty file named `.aerofoil-library` in **each mounted library root**, on the actual volume. AeroFoil never creates this file. Without it, that library is skipped during scans, missing-file cleanup, imports and uploads. The next full scan retries watcher registration once the volume returns. Automatic imports use the first available library.
- `AEROFOIL_DB_FILE`: override SQLite database file path (legacy `OWNFOIL_DB_FILE` also supported).
- `AEROFOIL_VERSION`: override app version label (legacy `OWNFOIL_VERSION` and `APP_VERSION` also supported).
- `AEROFOIL_SECRET_KEY`: Flask secret key used for sessions/cookies. Recommended to set a long random value in production (default: auto-generated at startup).
- `AEROFOIL_TRUST_PROXY_HEADERS`: enable trusting `X-Forwarded-For` when the proxy is in the trusted list (`true`/`false`, default: `false`).
- `AEROFOIL_TRUSTED_PROXIES`: comma-separated proxy IPs/CIDRs (default: empty), for example `192.168.1.10,192.168.1.11`.
- `AEROFOIL_AUTH_BLOCKED_COUNTRY_CODES`: comma-separated ISO country codes to block at auth boundary (legacy `OWNFOIL_AUTH_BLOCKED_COUNTRY_CODES` also supported).
- `AEROFOIL_AUTH_ALLOWED_COUNTRY_CODES`: comma-separated ISO country codes allowlist at auth boundary (legacy `OWNFOIL_AUTH_ALLOWED_COUNTRY_CODES` also supported).

### Storage and file watching

- `AEROFOIL_CONVERSION_STAGING_ENABLED`: enable fixed Docker staging path (`/app/conversion-tmp`) for uploads, archive extraction and temporary NSP/XCI conversion output (`true`/`false`, default: unset/disabled).
- `AEROFOIL_CONVERSION_STAGING_DIR` (legacy `OWNFOIL_CONVERSION_STAGING_DIR`): absolute path for uploads, archive extraction and temporary NSP/XCI conversion output. Without a staging path these operations use the selected library.
- `AEROFOIL_UPLOAD_TMP_DIR`: directory for temporary multipart upload files during request parsing (default: `<data>/tmp/uploads`; ensure enough free disk space for very large uploads).
- `WATCHDOG_POLLING`: set to `1`/`true`/`yes` to force polling-based file watcher observer.
- `AEROFOIL_WATCHDOG_POLL_INTERVAL_S`: delay between recursive filesystem snapshots when polling is enabled (default `10` seconds; range `1`-`3600`). Increase to `30` or `60` for lower idle filesystem/CPU overhead on large or network libraries. Longer intervals delay detection of external changes; snapshot time and file-stability checks add to that delay. Native watching is unaffected.

### Caches

- `SHOP_SECTIONS_CACHE_TTL_S`: cache TTL for `/api/shop/sections` (seconds). Use `none`/unset for rebuild-only (default), `0` to disable caching. Recommended: `none` for stable libraries, or `600`-`900` for periodic refresh.
- `SHOP_SECTIONS_ALL_ITEMS_CAP`: max number of items retained per discovery section before per-request slicing (default: `300`).
- `SHOP_SECTIONS_ALL_ITEMS_CAP_NO_TITLEDB`: max number of items retained per discovery section when TitleDB is unavailable (default: `120`).
- `MEDIA_INDEX_TTL_S`: cache TTL for icon/banner media index (seconds). Use `none`/unset for rebuild-only (default), `0` to disable caching. Recommended: `none` or `600`-`900`.
- `AEROFOIL_TITLES_TOTAL_CACHE_TTL_S`: cache TTL for `/api/titles` total-count cache (seconds, default: `300`; legacy `OWNFOIL_TITLES_TOTAL_CACHE_TTL_S` also supported).
- `AEROFOIL_TITLES_TOTAL_CACHE_MAX_ENTRIES`: max entries for `/api/titles` total-count cache (default: `256`; clamped to `16..4096`; legacy `OWNFOIL_TITLES_TOTAL_CACHE_MAX_ENTRIES` also supported).

### API limits

- `AEROFOIL_ACCESS_EVENTS_QUERY_MAX`: max rows returned by access-events API queries (legacy `OWNFOIL_ACCESS_EVENTS_QUERY_MAX` also supported; default `10000`).
- `AEROFOIL_ACTIVITY_API_MAX_LIMIT`: max rows returned by activity API queries (legacy `OWNFOIL_ACTIVITY_API_MAX_LIMIT` also supported; default `10000`).
- `AEROFOIL_CLIENTS_HISTORY_API_MAX_LIMIT`: max rows returned by clients-history API queries (legacy `OWNFOIL_CLIENTS_HISTORY_API_MAX_LIMIT` also supported; default `20000`).
- `AEROFOIL_CLIENTS_HISTORY_CSV_MAX_LIMIT`: max rows exported by clients-history CSV endpoints (legacy `OWNFOIL_CLIENTS_HISTORY_CSV_MAX_LIMIT` also supported; default `50000`).

### Web server and logging

- `AEROFOIL_HOST`: bind host for the web server (default: `0.0.0.0`).
- `AEROFOIL_PORT`: bind port for the web server (default: `8465`).
- `AEROFOIL_WSGI_THREADS`: Waitress worker thread count (default: `32`).
- `AEROFOIL_WSGI_CONNECTION_LIMIT`: max concurrent Waitress channels (default: `1000`).
- `AEROFOIL_WSGI_CHANNEL_TIMEOUT_S`: idle channel timeout in seconds (default: `120`).
- `AEROFOIL_WSGI_CLEANUP_INTERVAL_S`: Waitress cleanup interval in seconds (default: `30`).
- `AEROFOIL_WSGI_MAX_REQUEST_BODY_SIZE`: max HTTP request body size in bytes for Waitress (default: `68853694464`, about `64.125 GiB`).
- `AEROFOIL_USE_FLASK_DEV`: set to `true`/`1` to force Flask dev server instead of Waitress.
- `AEROFOIL_STATIC_MAX_AGE_S`: static asset cache max-age in seconds (legacy `OWNFOIL_STATIC_MAX_AGE_S` also supported; default `3600`).
- `LOG_LEVEL`: Log level: DEBUG, INFO, WARNING, ERROR, CRITICAL (default: INFO)

## Settings recovery

AeroFoil saves changes through a temporary file in the configuration directory. Keep the directory writable and mount the entire directory in Docker. The adjacent `settings.yaml.lock` file coordinates writers and can remain in place when AeroFoil stops.

After a change, `settings.yaml.bak` holds the previous configuration. Protect it like `settings.yaml` because it can contain credentials. If the primary file is missing, empty, malformed, or has a non-mapping root, AeroFoil restores the backup and logs a warning. Check recent changes after recovery, especially credentials and access settings. If a damaged file has no usable backup, repair it or restore a known good copy before restarting. For an intentional reset, stop AeroFoil and move both YAML files out of the config directory.

Environment overrides apply at runtime. Saving another setting preserves the underlying YAML values.
