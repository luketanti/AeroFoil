# AeroFoil Add-on SDK · API 1

Give the entire SDK ZIP to an agent or extract it for local development. **Only upload an individual add-on ZIP to AeroFoil.** The kit includes a test host, four starters, three working examples and offline tools for Python 3.11+. No server, pip install, credentials or network connection are required for the bundled tests.

## Start here

From the extracted `aerofoil-addon-sdk` directory, run the following commands.

```sh
python -m unittest discover -s tests -v
python tools/validate_addon.py templates/minimal
python tools/package_addon.py templates/minimal
python tools/validate_addon.py dist/minimal.zip
```

Upload `dist/minimal.zip` in **Settings → Add-ons**, enable it and open Profile. Change the welcome message in the add-on settings.

## Give this to your coding agent

> Extract the attached AeroFoil SDK. Read AGENTS.md first. Build a standalone API 1 add-on for [describe the goal]. Users with [permissions] should be able to [actions] on [pages]. It should store [data] and integrate with [events or services]. Include source, tests, configuration instructions and the validated installable ZIP. Report any capability missing from the documented API.

## Find your starting point

| Folder | What it demonstrates |
| --- | --- |
| [Minimal](templates/minimal) | Profile widget with an editable welcome message |
| [Dashboard](templates/dashboard) | Admin menu, native page components and endpoint |
| [Library extension](templates/library_extension) | Filter, title tab, event, storage and activity widget |
| [Download provider](templates/download_provider) | Search callback with synthetic results using a reserved domain |
| [Upload Manager](examples/upload_manager) | Parallel browser transfers, multipart ZIP and RAR, resume, cancellation and server-side imports |
| [Personal shelf](examples/personal_shelf) | Per-user collections, events, services and activity tracking |
| [Local catalog](examples/local_catalog) | Custom page assets, settings, locations, search and optional reporting |

[Development guide](DEVELOPMENT_GUIDE.md) · [API signatures](API_REFERENCE.md) · [Full developer manual](ADDONS.md) · [Compatibility and limitations](COMPATIBILITY.md)

The SDK source in the AeroFoil repository is assembled by `python tools/build_addon_sdk.py`. Use the extracted kit for the commands above. The builder generates host declarations, reference material and validation code and copies the examples from the same checkout.
