# AeroFoil

[![Latest Release](https://img.shields.io/github/v/release/luketanti/AeroFoil)](https://github.com/luketanti/aerofoil/releases/latest)
[![Docker Pulls](https://img.shields.io/docker/pulls/luketanti/aerofoil)](https://hub.docker.com/r/luketanti/aerofoil)
[![Docker Image Size](https://img.shields.io/docker/image-size/luketanti/aerofoil/latest?arch=amd64)](https://hub.docker.com/r/luketanti/aerofoil/tags)
![Platforms](https://img.shields.io/badge/platforms-amd64%20%7C%20arm64-8A2BE2)
[![Discord](https://img.shields.io/badge/Discord-Join%20Server-5865F2?logo=discord&logoColor=white)](https://discord.gg/gGy7hWxJeP)

AeroFoil is a self-hosted Nintendo Switch library manager. Browse your collection
in a web browser, see which updates and DLC are missing, and connect CyberFoil,
Sphaira or Tinfoil to your own shop.

- Scan, organize and upload packages, including files in ZIP and RAR archives.
- Give each user their own permissions, content rating limits and save backups.
- Track title requests and automate update searches with Prowlarr.
- Extend AeroFoil with [Python add-ons](ADDONS.md) for collections, pages and integrations.

## Quick start

With Docker Compose installed, save [docker-compose.yml](docker-compose.yml)
in a new directory. Replace `/your/game/directory` with the absolute path to
your library. Keep the `/games` side of the mount unchanged.

The file uses host networking for [LAN discovery](docs/clients.md#lan-discovery).
If your Docker setup uses bridge networking, remove `network_mode: host` and
uncomment `ports:` and the `8465:8465/tcp` mapping.

Run these commands from the directory containing the file.

```sh
docker compose up -d
docker compose ps
```

### First sign-in

1. Open [localhost:8465/users](http://localhost:8465/users) on the server or
   `http://<server-ip>:8465/users` from its private network. Create the first admin account.
2. In **Settings → Library**, confirm that `/games` appears under **Library Paths**
   and select **Scan library**. For a Python installation, add your local folder instead.
3. Open **Library** to browse. If titles appear as `Unrecognized` during the
   first TitleDB download, refresh the page after it finishes.

## Documentation

| Guide | Topics |
| --- | --- |
| [Installation and deployment](docs/deployment.md) | Docker, Python, upgrades, health checks and reverse proxies |
| [Configuration](docs/configuration.md) | Environment variables, file watching, caches and settings recovery |
| [Library](docs/library.md) | Identification, uploads, NUP packs, conversion and metadata sources |
| [Users and permissions](docs/accounts.md) | Rating limits, requests, save backups and cheats |
| [Console clients](docs/clients.md) | CyberFoil, Sphaira, LAN discovery and shop settings |
| [Automatic downloads](docs/downloads.md) | Prowlarr, torrent and Usenet clients, queues and imports |
| [Client API](docs/api.md) | Title details, screenshots and Save Sync |
| [Add-ons](ADDONS.md) | Installation, examples and the [developer SDK](ADDONS.md#standalone-development-kit) |

## Support and contributing

Join [Discord](https://discord.gg/gGy7hWxJeP) for setup help or
[search GitHub issues](https://github.com/luketanti/AeroFoil/issues) to report bugs
and suggest features. Follow the [security policy](SECURITY.md) to report
vulnerabilities privately.

For code changes, [set up Python](docs/deployment.md#using-python) and run
`python -m unittest discover -s tests` from the repository root before opening a pull request.

## Acknowledgements

AeroFoil builds on [OwnFoil](https://github.com/a1ex4/ownfoil), originally
created by [@a1ex4](https://github.com/a1ex4).

AeroFoil also uses these community projects.

- [TitleDB](https://github.com/blawar/titledb) and [NUT](https://github.com/blawar/nut) by [@blawar](https://github.com/blawar) for game metadata and regional datasets.
- [NSZ](https://github.com/nicoboss/nsz) by [@nicoboss](https://github.com/nicoboss) for package compression.
- [nx-versions](https://github.com/16BitWonder/nx-versions) by [@16BitWonder](https://github.com/16BitWonder) for update and DLC version information.
- [Switch-Ghidra-Guides](https://github.com/borntohonk/Switch-Ghidra-Guides) by [@borntohonk](https://github.com/borntohonk) for offline title identification and metadata extraction.
- [switch-cheats-db](https://github.com/HamletDuFromage/switch-cheats-db) by [@HamletDuFromage](https://github.com/HamletDuFromage) for a compatible cheat archive.
- [GeoLite.mmdb](https://github.com/P3TERX/GeoLite.mmdb) by [@P3TERX](https://github.com/P3TERX) for distributing MaxMind's GeoLite2 IP geolocation database.

Thank you to all our [contributors](https://github.com/luketanti/AeroFoil/graphs/contributors)
and community members who report issues, suggest features and help improve AeroFoil.

## License

AeroFoil is available under the [MIT License](LICENSE).
