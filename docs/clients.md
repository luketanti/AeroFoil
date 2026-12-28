[← AeroFoil](../README.md#documentation)

# Connecting console clients

## CyberFoil setup

In CyberFoil settings, set the remote URL to `http://<server-ip>:8465` using
the server's LAN address. For an HTTPS reverse proxy, use its public URL,
for example `https://shop.example.org`. For private shops, enter the username
and password of an AeroFoil account with shop access.

See the [client API](api.md) for title details, screenshots and save backups.

### CyberFoil virtual compressed streaming

Enable or disable **CyberFoil virtual compressed streaming** in
**Settings → Shop → Access And Delivery**. It is enabled by default.

- Enabled: AeroFoil decompresses content as it is requested and sends CyberFoil
  a virtual uncompressed file: `.nsz` -> `.nsp`, `.ncz` -> `.nca`, and `.xcz` -> `.xci`.
  CyberFoil receives uncompressed data for installation.
- Disabled: AeroFoil sends the original compressed file, leaving decompression
  to the client.

The compressed library file stays unchanged. AeroFoil does not save a full
uncompressed copy or use the conversion staging directory for virtual streaming.
This shifts decompression work to the server and transfers the uncompressed
size over the network, so server CPU and network speed affect throughput.

The feature applies to requests identified as CyberFoil by their `User-Agent`.
Sphaira, Tinfoil, and ordinary web downloads receive the original compressed files.

Virtual streams support one byte range per request, including open-ended and
suffix ranges. Invalid or multiple ranges return HTTP `416`. NSZ range requests
can seek within block-compressed NCZ entries; solid compression may require
decompressing and discarding earlier data. NCZ and XCZ ranges are read from
the beginning of the virtual stream.

AeroFoil writes `CyberFoil virtual stream: <source> -> <virtual output>` to
the application log for each virtual response. If creating the response fails,
it logs the error and falls back to serving the original compressed file.

## Sphaira

Sphaira's dedicated Ownfoil menu can connect using the `OPTIONS /`
handshake and read-only `/api/graphql` catalogue. It supports paged browsing,
search, installed-title filters, updates, DLC, title details and download links.
Screenshots are fetched and cached by AeroFoil, then served to Sphaira as JPEG
images through the server, so the console does not need direct access to the
upstream image CDN. Page and full-screen views use separate image sizes.
Private shops use the same shop username/password as other clients. Frozen
accounts and per-user age limits also apply. The external Tinfoil/CyberFoil-only
restriction, when enabled, continues to block native Sphaira access off the LAN.

Sorting by date added uses file insertion
order; display-version labels are unavailable in the current library schema.
Native dump uploads and save backups are not advertised by this integration.

## LAN discovery

Enable **Settings → Shop → Access And Delivery → LAN discovery** to advertise
this server to compatible clients on the local IPv4 network. Sphaira is compatible
with LAN discovery. Discovery is disabled by default.
You can choose a discovery name and advertised web port; `0` uses the application
port (`AEROFOIL_PORT`, with the existing legacy fallback, default `8465`). If Docker
maps a different host TCP port, set the advertised web port to that host port.

Allow inbound **UDP 8465** and the TCP web port in the host firewall. Both Compose
files use `network_mode: host` so LAN broadcasts can reach the container on
supported platforms. Host networking uses the application port directly and
does not use port mappings. If your platform cannot deliver LAN broadcasts,
use bridge networking with a published TCP web port and enter the server address manually.
Guest Wi-Fi isolation and separate subnets can also prevent discovery.

### Docker networking and discovery

Publishing TCP and UDP port `8465` does not guarantee that LAN discovery broadcasts
reach a container on a Docker bridge network. If the server is reachable by its
address but is absent from the client's discovery list, use host networking where
your Docker platform supports LAN broadcast delivery:

```yaml
services:
  aerofoil:
    image: luketanti/aerofoil:latest
    network_mode: host
    # Keep your existing environment and volume mappings.
```

In your Compose configuration, add `network_mode: host` at the same level as
`image:`, `environment:` and `volumes:`. Remove the service's `ports:` block and
`networks:` entry. Remove the top-level network declaration only if no other
service uses it, then redeploy to recreate the container.

The web interface uses the Docker host's LAN IP and application port (default
`8465`). Host networking does not use port mappings; if you previously mapped a
different web port, set `AEROFOIL_PORT` to that port. Leave the advertised web port
at `0` to use the application port. Allow inbound UDP `8465` from your LAN in the
host firewall, and enable discovery in this server's AeroFoil settings.

If a reverse proxy previously reached AeroFoil by container name on a shared
Docker network, update its upstream address to the Docker host's LAN IP and
AeroFoil's application port.

Host mode is one option; discovery requires LAN broadcast delivery to the container.
Macvlan/IPvlan networks configured for LAN broadcast delivery or a broadcast relay
can also support discovery. Bridge networking remains suitable for manually
configured server addresses.

Discovery advertises the name, version, public-shop flag, web port and configured
remote host. Its stable server ID is stored in `config/discovery_uid`; preserve that
file with the configuration volume.

## Shop settings

Open **Settings → Shop** to choose public or private access and customize
the message of the day (MOTD) for Tinfoil.

MOTD supports variables and optional API-backed variables:

- Built-in variables: `{username}`, `{user_id}`, `{is_admin}`, `{shop_access}`, `{backup_access}`, `{frozen}`, `{client_uid}`, `{remote_addr}`, `{user_agent}`, `{host}`, `{path}`, `{date}`, `{time}`, `{datetime}`, `{timestamp}`.
- Optional custom MOTD API URL:
  - Plain text response is exposed as `{api_text}`.
  - JSON object responses expose `{api_<key>}` for each key (for example `{"reason":"..."}` gives `{api_reason}`).
- `Enable MOTD` can disable MOTD output entirely while keeping other remote behavior unchanged.

The encryption option only affects the Tinfoil payload; the web interface and admin UI remain accessible as normal.
Encryption uses the Tinfoil public key and AES, and requires the `pycryptodome` dependency.
`Fast transfer mode` prioritizes throughput for `/api/get_game` by skipping per-chunk transfer accounting; Activity live byte counters and exact transfer bytes may be less precise.

The Shop settings also include login protection controls: temporary IP lockout after repeated failed auth attempts, a permanent IP/CIDR blacklist, and an admin view to list and unlock current temporary lockouts.
