# Installing with Docker or Podman

You need a host with Docker or Podman. Images are built for `amd64` and `arm64`.

The commands use `docker`; with Podman replace it with `podman`, except where noted.

1. **Create the master key**, once. It encrypts the firewalls' API secrets and the users' TOTP secrets in the database.

   ```sh
   mkdir opnsdash && cd opnsdash
   docker run --rm ghcr.io/novyalive/novya-opnsdash:latest key generate > key
   ```

   The container runs as user 65532, which must be able to read the file. Nobody else should:

   ```sh
   # Docker, or Podman as root
   sudo chown 65532:65532 key && sudo chmod 400 key

   # rootless Podman
   podman unshare chown 65532:65532 key && podman unshare chmod 400 key
   ```

   On systems with SELinux (Fedora, RHEL) add `,Z` to the key volume in the next step: `:ro,Z`, and `:Z` to the backup folder in the commands further down.

2. **Start it.**

   ```sh
   docker run -d --name opnsdash --restart unless-stopped \
     -p 127.0.0.1:8080:8080 \
     -v ./key:/run/secrets/opnsdash_key:ro \
     -v opnsdash-data:/data \
     ghcr.io/novyalive/novya-opnsdash:latest
   ```

   Or download [`compose.yaml`](../compose.yaml) into the same folder and run `docker compose up -d`.

3. **Create the first user.** The command prints a temporary password.

   ```sh
   docker exec opnsdash /usr/local/bin/opnsdash user create alice
   ```

4. **Sign in** at `http://localhost:8080`, or at your reverse proxy's address. You choose a new password and set up two-factor authentication. More users can be added in Settings › Users.

   Lost phone: `docker exec opnsdash /usr/local/bin/opnsdash user reset-totp alice`.

5. **[Register a firewall](guide/firewalls.md)** from **Firewalls**, **Register a firewall**.

For real use put an [HTTPS reverse proxy](reverse-proxy.md) in front: the session cookie requires HTTPS, and only `http://localhost` works without it. Keep the interface on your management network or VPN, never on the internet.

Firewalls that the dashboard cannot reach need the [Tunnel](configuration.md#tunnel).

## Backup and restore

You need **two things, kept in two different places**: the database and the master key. Without the key the API secrets, the TOTP secrets and the tunnel's private key cannot be read. The other way round, whoever steals only the database cannot use your API keys.

If you lose the key, every firewall's API key and every user's TOTP must be set up again. With the Tunnel, the service also refuses to start until you delete the row in the database's `tunnel_key` table; then every Tunnel firewall must be removed, cleaned of its `opnsdash` WireGuard instance and peer, and registered again.

Back up the database while the service runs (do not just copy the file):

```sh
mkdir -p backup
docker run --rm -v opnsdash-data:/data -v ./backup:/backup alpine:3.22 \
  sh -c 'apk add -q sqlite && sqlite3 /data/opnsdash.db ".backup /backup/opnsdash-$(date +%F).db"'
```

Restore, with **the same master key**:

```sh
docker stop opnsdash
docker run --rm -v opnsdash-data:/data -v ./backup:/backup alpine:3.22 sh -c '
  rm -f /data/opnsdash.db-wal /data/opnsdash.db-shm &&
  cp /backup/<file>.db /data/opnsdash.db && chown 65532:65532 /data/opnsdash.db'
docker start opnsdash
```

## Upgrade

Back up, pull the new image, then remove and recreate the container with the same command (with Compose: `docker compose pull && docker compose up -d`). The database is migrated at startup. Going back to an older version means restoring the backup. [Upgrading](upgrading.md) says what changes with each version.
