# Compatibility and limits

This kit targets the API 1 host revision from which it was built. Python 3.11 or newer is required for the kit. Match the deployed Python version for final syntax checks. Older API 1 builds can lack newer methods. Check availability before calling optional features and state the required host features in your README.

## What validation covers

Source validation constructs the same ZIP as packaging. ZIP validation uses the host extraction and settings rules, compiles Python files without executing them, and checks for a top-level synchronous register function callable with one positional argument. The SDK requires an explicit function even if a dynamically assigned callable could work at runtime.

The installer accepts stored and deflated ZIPs up to 10 MiB, 32 MiB expanded, 512 entries, and a 64 KiB manifest. Use the archive root or one wrapper folder. See [the installation guide](ADDONS.md#install-from-a-zip) for details. Keep filenames portable across operating systems.

Static checks cannot prove code is safe or verify imports, registration, UI behavior, credentials or compatibility with existing saved settings. **Review code before using MockHost or enabling any package.** Add-ons execute with the permissions of their Python process. The mock provides no isolation from arbitrary file or network operations.

## What the mock covers

The kit reuses host registration checks, settings defaults, UI definitions, event delivery, hooks, service calls and SQLite storage operations. Mock accounts use fixture IDs. The live host uses account-specific storage keys. The mock records queue requests and maintenance calls, provides temporary staging and uses injected library rows.

The mock skips Flask routing, authentication, permission enforcement, rating filters, templates, browser rendering, automatic timers, client adapter validation, actual transfers and real library publishing. 7-Zip discovery returns None. Direct publish_file raises NotImplementedError. import_file records an import without moving data or running a scan. Browser transfers require a live AeroFoil host with the shared transfer API. Live download clients use the host's protocol-specific job formats. Test these integrations on an isolated host. Local Catalog's optional Telegram and Discord integrations need the live host or extra dependencies. Leave reporting on Log only during local tests.

The type stubs describe available methods and parameter names. Consult the manual for response shapes. Keep imports of SDK modules out of runtime code.
