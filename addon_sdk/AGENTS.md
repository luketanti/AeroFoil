# Instructions for an AeroFoil add-on developer

1. Read the goal, [development guide](DEVELOPMENT_GUIDE.md), [API reference](API_REFERENCE.md) and relevant sections of [ADDONS.md](ADDONS.md). Check [compatibility](COMPATIBILITY.md) before choosing integrations.
2. Copy the closest starter under a new folder. Use a unique stable lowercase package ID. Preserve the ID on updates. Keep the SDK and AeroFoil unchanged.
3. Write a standalone API 1 package with a release `version` such as `1.0.0` in `addon.json` and `__init__.py` defining `register(api)`. Use relative imports for package modules. Use only documented host APIs. Explain any missing capability instead of inventing methods.
4. Prefer native components and narrowly scoped permissions. Validate input, ownership, access and content restrictions on every custom endpoint. Use per-user storage for personal data. Keep secrets out of code, logs, examples, archives and API responses.
5. Declare settings in the manifest. Use host storage, staging, library operations, services and lifecycle hooks where applicable. Keep network work bounded, honor timeouts and release resources. Document runtime dependencies. The host cannot install packages from a manifest.
6. Write synthetic tests outside the add-on folder. Run static validation before executing trusted code. Use MockHost for callback tests. Do not contact live services or use real credentials in tests.
7. Run tests, package only the add-on folder, validate the resulting ZIP and inspect its file list. Record checks actually run and any remaining real-host checks.
8. Return the installable ZIP, source, tests, README and changelog. Include permissions, setup, settings, upgrade steps, stored data and uninstall behavior. Keep the SDK itself out of the add-on archive.
