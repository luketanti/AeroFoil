[← AeroFoil](../README.md#documentation)

# Installation and deployment

## Docker Compose

Follow the [quick start](../README.md#quick-start) to use the published image.
The [Compose file](../docker-compose.yml) uses host networking for
[LAN discovery](clients.md#lan-discovery). For manual connections on a Docker
bridge, remove `network_mode: host` and uncomment the TCP port mapping.
If you change the host port, use that port in the browser and client URLs.

| Container path | What to mount |
| --- | --- |
| `/games` | Your library. Allow writes for uploads, organization and conversion. |
| `/app/config` | Persistent settings, console keys and discovery ID. |
| `/app/data` | Persistent database, save backups and cached data. |
| `/app/conversion-tmp` | Optional staging space for uploads, extraction and conversion. Use a fast disk with enough free space. |
| `/downloads` | Optional completed downloads. Match the path reported by your [download client](downloads.md). |

Set `PUID` and `PGID` to the numeric user and group that should own the app files
(default `1000:1000`). On Linux, run `id` to check these values.
For production, set `AEROFOIL_SECRET_KEY` to a persistent random secret in the
service environment. Keep secrets out of version control.

### Updating

Back up the config and data directories before upgrading. In the directory
containing your Compose file, pull the image and recreate the service.

```sh
docker compose pull
docker compose up -d
docker compose ps
```

### Docker run

Replace the three host paths before starting the container. This example uses
bridge networking and stores temporary conversion output in the library.

```sh
docker run -d -p 8465:8465 \
  -v /your/game/directory:/games \
  -v /your/config/directory:/app/config \
  -v /your/data/directory:/app/data \
  --name aerofoil \
  luketanti/aerofoil:latest
```

Continue with [first sign-in and library setup](../README.md#first-sign-in).

### Container health checks

Both Docker images check `/readyz` every 30 seconds using the configured internal
host and port. The Compose services inherit this check. Docker allows a 60-second
startup period and marks the container unhealthy after three consecutive failures.
Use `docker compose ps` to see the status.

- `GET /healthz` returns HTTP 200 when the web server can respond.
- `GET /readyz` returns HTTP 200 when AeroFoil can read the library database,
  or HTTP 503 when it cannot. An empty library is ready. Background scans,
  external metadata services and download clients do not gate readiness.

Both probes are public and return only a status. The [Helm chart](../chart/) uses liveness
for startup and process checks and readiness to control traffic. Detailed
diagnostics at `/api/manage/health` remain restricted to admins.

## Using Python

Use Python 3.11 or newer. Run the following commands in your chosen Python environment.

```bash
git clone https://github.com/luketanti/AeroFoil.git
cd AeroFoil
python -m pip install -r requirements.txt
python app/app.py
```

After pulling updates, run `python -m pip install -r requirements.txt` in the same environment before restarting AeroFoil.

By default, `python app/app.py` runs AeroFoil with the Waitress WSGI server (production-oriented). Set `AEROFOIL_USE_FLASK_DEV=true` only if you need the Flask development server for debugging.

After installing dependencies, you can also use [Start.bat](../Start.bat) on
Windows or [start.sh](../start.sh) on Unix. Both scripts persist a session key.
The Unix script also prompts for an admin password when run interactively.

For multipart ZIP or RAR uploads, install 7-Zip with support for the relevant
format. Both Docker images include 7-Zip and the
[Debian RAR plug-in](https://packages.debian.org/trixie/7zip-rar).

## Reverse proxy

If you run AeroFoil behind a reverse proxy (e.g. Nginx Proxy Manager), AeroFoil will only trust `X-Forwarded-For` when explicitly configured.

You can set this from **Settings → Shop → Reverse Proxy**, via `settings.yaml`, or with environment variables (`AEROFOIL_TRUST_PROXY_HEADERS` and `AEROFOIL_TRUSTED_PROXIES`).

The Reverse Proxy panel shows the peer address and `X-Forwarded-For` value of your current request, so you can see which address your proxy connects from. Environment variables take precedence: when one is set, the matching field is read-only in the UI. Catch-all ranges such as `0.0.0.0/0` or `::/0` are rejected because they would let any client spoof its IP address.

In `config/settings.yaml`:

```yaml
security:
  trust_proxy_headers: true
  trusted_proxies:
    - 192.168.1.10  # Replace with the address of your reverse proxy.
```

Trust only the proxies that forward requests to AeroFoil. For [resumable uploads](library.md#uploads),
allow GET, POST, PUT and DELETE under `/api/upload/transfers` with request bodies
up to 64 MiB.

See [configuration and recovery](configuration.md) for all deployment options.
